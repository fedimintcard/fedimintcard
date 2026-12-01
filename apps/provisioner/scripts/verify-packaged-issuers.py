"""Check the native Setup artifact against this checkout's public registry trust configuration."""
import json
import sys
from pathlib import Path
from zipfile import ZipFile

artifact = Path(sys.argv[1])
trust = json.loads((Path(__file__).resolve().parents[1] / "src/registryTrust.json").read_text())
if trust["defaultEndpoint"] != "production" or len(set(trust["issuers"].values())) < 2:
    sys.exit("Setup release requires distinct pinned Production and Test issuers and a Production default")
if artifact.suffix == ".aab":
    with ZipFile(artifact) as bundle:
        js = bundle.read("base/assets/index.android.bundle")
else:
    js = artifact.read_bytes()
for origin, point in trust["issuers"].items():
    if origin.encode() not in js or point.encode() not in js:
        sys.exit(f"Setup bundle is missing the configured registry or issuer for {origin}")

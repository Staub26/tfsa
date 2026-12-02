"""Scripts dos DUBLÊS de ferramentas (executáveis falsos). Não são as ferramentas reais."""
from conftest import FIXTURES, TARGET_ROOT

FX = str(FIXTURES)

CHECKOV = f'''
import sys, pathlib, json, os
a = sys.argv[1:]
if a == ["--version"]:
    print("3.3.29"); sys.exit(0)
out = pathlib.Path(a[a.index("--output-file-path") + 1]); tgt = a[a.index("-d") + 1]
(out / "env_seen.txt").write_text(json.dumps(sorted(k for k in os.environ if k.startswith(("AWS_", "ARM_", "BC_")))))
txt = pathlib.Path("{FX}/checkov/azure_real.json").read_text().replace("{TARGET_ROOT}", tgt)
(out / "results_json.json").write_text(txt); sys.exit(1)
'''
TFSEC = f'''
import sys, pathlib
a = sys.argv[1:]
if a == ["--version"]:
    print("v1.28.14"); print("tfsec is joining the Trivy family", file=sys.stderr); sys.exit(0)
out = pathlib.Path(a[a.index("--out") + 1])
out.write_text(pathlib.Path("{FX}/tfsec/azure_real.json").read_text().replace("{TARGET_ROOT}", a[0])); sys.exit(1)
'''
KICS = f'''
import sys, pathlib
a = sys.argv[1:]
if a == ["version"]:
    print("Keeping Infrastructure as Code Secure 2.1.20"); sys.exit(0)
out = pathlib.Path(a[a.index("-o") + 1]); tgt = a[a.index("-p") + 1]
(out / "results.json").write_text(pathlib.Path("{FX}/kics/azure_real.json").read_text().replace("../terragoat/terraform/azure", tgt)); sys.exit(50)
'''
TERRASCAN_HANG = '''
import sys, time
if sys.argv[1:] == ["version"]:
    print("version: v1.19.9"); sys.exit(0)
time.sleep(60)
'''
TERRAFORM = f'''
import sys, pathlib, os
log = pathlib.Path(os.environ.get("FAKE_TF_LOG", "/dev/null"))
with log.open("a") as fh: fh.write(" ".join(sys.argv[1:]) + "\\n")
a = sys.argv[1:]
if a[:1] == ["version"]:
    print('{{"terraform_version": "1.9.5"}}'); sys.exit(0)
if a[0] == "init":
    pathlib.Path(".terraform").mkdir(); sys.exit(0)
if a[0] == "validate":
    print(pathlib.Path("{FX}/terraform_validate/synthetic_invalid.json").read_text()); sys.exit(1)
sys.exit(99)
'''



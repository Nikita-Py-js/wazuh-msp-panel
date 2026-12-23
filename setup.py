"""Root-only provisioning, using the VM's own installation credentials."""
import os
import shlex
import shutil
import tempfile
from pathlib import Path
from access import bootstrap, view
from wazuh_api import API, Problem

CERTS = "/etc/wazuh-indexer/certs"


def prepare():
    if os.geteuid() != 0:
        raise SystemExit("Запустите установку через sudo.")
    dest = Path("/etc/wazuh-msp")
    dest.mkdir(mode=0o755, exist_ok=True)
    for src, to in [(CERTS+"/root-ca.pem", "indexer-ca.pem"),
                    ("/etc/wazuh-manager/certs/root-ca.pem", "manager-ca.pem")]:
        shutil.copyfile(src, dest/to)
        (dest/to).chmod(0o644)
    var = os.environ.get("MSP_MANAGER_PASSWORD")
    if not var:
        lines = Path("/etc/wazuh-manager/export/credentials.env").read_text().splitlines()
        var = next(shlex.split(x.split("=", 1)[1])[0] for x in lines
                   if x.startswith("WAZUH_MANAGER_API_PASSWORD="))
    fd, tmp = tempfile.mkstemp(dir=dest)
    with os.fdopen(fd, "w") as f:
        f.write(var)
    os.chmod(tmp, 0o600)
    os.environ["CREDENTIALS_DIRECTORY"] = str(dest)
    # Check both API connections before replacing the cached service credential.
    with tempfile.TemporaryDirectory(dir="/run") as t:
        os.symlink(tmp, t+"/manager")
        os.environ["CREDENTIALS_DIRECTORY"] = t
        api = API(None, cert_dir=CERTS)
        try:
            api.load()
            bootstrap(api)
            state = view(api.load())
            print("MSP_Engineer:", state["profile"], "groups:", len(state["clients"]),
                  "engineers:", len(state["engineers"]))
            os.replace(tmp, dest/"manager")
        finally:
            Path(tmp).unlink(missing_ok=True)
            api.close()


if __name__ == "__main__":
    try:
        prepare()
    except Problem as e:
        raise SystemExit(str(e))

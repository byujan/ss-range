# infra/attribution/tests/test_nodes_shellcheck.py
import shutil, subprocess, glob, pytest

@pytest.mark.skipif(not shutil.which("shellcheck"), reason="shellcheck not installed")
def test_all_node_scripts_pass_shellcheck():
    scripts = glob.glob("nodes/*.sh")
    assert scripts, "no node scripts found"
    for s in scripts:
        r = subprocess.run(["shellcheck", "-S", "warning", s], capture_output=True, text=True)
        assert r.returncode == 0, f"{s}:\n{r.stdout}"

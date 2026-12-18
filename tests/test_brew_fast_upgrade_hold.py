"""Exercise only shell functions; never invoke brew upgrade."""
import os
import re
import subprocess
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "roles/site_agents/templates/host-updates.d/10-brew.sh.j2"


def test_paseo_is_held_with_any_override():
    source = SOURCE.read_text()
    held = re.search(r"held_casks\(\) \{.*?\n\}", source, re.S).group()
    report = re.search(r"report_sudo_casks\(\) \{.*?\n\}", source, re.S).group()
    for var in ("HOST_UPDATES_SKIP_CASKS", "BREW_FAST_UPGRADE_SKIP_CASKS"):
        for override in (None, "", "other", "other paseo"):
            env = dict(os.environ, MISSING_APP_CASKS="missing")
            env.pop("HOST_UPDATES_SKIP_CASKS", None)
            env.pop("BREW_FAST_UPGRADE_SKIP_CASKS", None)
            if override is not None:
                env[var] = override
            script = held + "\nheld_casks"
            result = subprocess.run(["bash", "-c", script], env=env, text=True, capture_output=True, check=True)
            assert "paseo" in result.stdout.splitlines()
            # Stub every external probe; the reporting path must retain paseo too.
            script = held + "\n" + report + "\nsudo_casks() { :; }; brew() { echo paseo; }; ggrep() { grep \"$@\"; }; report_sudo_casks"
            result = subprocess.run(["bash", "-c", script], env=env, text=True, capture_output=True, check=True)
            assert "held, not upgraded" in result.stdout
            assert "paseo" in result.stdout


def test_run_brew_pass_separates_formula_and_cask_upgrades():
    source = SOURCE.read_text()
    funcs = []
    for name in ("held_casks", "brew_outdated_formulae", "brew_outdated_casks", "run_brew_pass"):
        funcs.append(re.search(rf"{name}\(\) \{{.*?\n\}}", source, re.S).group())
    script = "\n".join(funcs) + """
run_brew_update() { return 0; }
sudo_casks() { :; }
report_sudo_casks() { :; }
unquarantine_casks() { :; }
ggrep() { grep "$@"; }
gawk() { awk "$@"; }
pgrep() { return 1; }
brew() {
  if [ "$1" = "outdated" ] && [ "$2" = "--formula" ]; then
    echo jq
    return 0
  fi
  if [ "$1" = "outdated" ] && [ "$2" = "--cask" ] && [ "$3" = "--greedy" ]; then
    printf 'ant\\npaseo\\n'
    return 0
  fi
  if [ "$1" = "upgrade" ]; then
    echo "UPGRADE: $*"
    return 0
  fi
  return 0
}
run_brew_pass
"""
    env = dict(os.environ, MISSING_APP_CASKS="")
    env.pop("HOST_UPDATES_SKIP_CASKS", None)
    env.pop("BREW_FAST_UPGRADE_SKIP_CASKS", None)
    result = subprocess.run(["bash", "-c", script], env=env, text=True, capture_output=True, check=True)
    lines = [line for line in result.stdout.splitlines() if line.startswith("UPGRADE: ")]
    assert lines == [
        "UPGRADE: upgrade --formula jq",
        "UPGRADE: upgrade --cask --greedy ant",
    ]


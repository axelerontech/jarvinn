#!/usr/bin/env bash
set +x
set -euo pipefail

ORG_URL=""
PROJECT=""
JARVINN_BIN=""
READ_STDIN=0
NEUTRALIZE_ENV=1
RUN_CHECK=0

usage() {
    cat <<'USAGE'
Usage:
  scripts/update-azdo-token.sh --org URL [--project NAME] [--check] [--stdin] [--no-neutralize-env]

Examples:
  scripts/update-azdo-token.sh --org https://dev.azure.com/example-org
  scripts/update-azdo-token.sh --org https://dev.azure.com/example-org --check --project "Example Project"
  pass show azdo/example-org | scripts/update-azdo-token.sh --org https://dev.azure.com/example-org --stdin

Options:
  --org URL              Required Azure DevOps organization URL, e.g. https://dev.azure.com/example-org.
  --project NAME         Project used only for the optional read-only --check.
  --check                Verify with read-only `ops ci azdo list --limit 1` after storing.
  --stdin                Read token from stdin instead of hidden interactive prompt.
  --no-neutralize-env    Do not comment active AZURE_DEVOPS_EXT_PAT* assignments in local env files.
  --jarvinn PATH         jarvinn binary to use. Default: PATH, ~/.local/bin/jarvinn, then ./zig-out/bin/jarvinn.
  -h, --help             Show this help.

Security notes:
  - Do not pass the PAT as an argument; process arguments can be visible to other tools.
  - This script does not print the token and does not write it to .env files.
  - Existing shell sessions may still have old env vars; run `unset AZURE_DEVOPS_EXT_PAT` or open a new shell.
USAGE
}

die() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

find_jarvinn() {
    if [[ -n "$JARVINN_BIN" ]]; then
        [[ -x "$JARVINN_BIN" ]] || die "jarvinn binary is not executable: $JARVINN_BIN"
        printf '%s\n' "$JARVINN_BIN"
        return 0
    fi
    if command -v jarvinn >/dev/null 2>&1; then
        command -v jarvinn
        return 0
    fi
    if [[ -x "$HOME/.local/bin/jarvinn" ]]; then
        printf '%s\n' "$HOME/.local/bin/jarvinn"
        return 0
    fi
    if [[ -x "./zig-out/bin/jarvinn" ]]; then
        printf '%s\n' "./zig-out/bin/jarvinn"
        return 0
    fi
    die "could not find jarvinn; pass --jarvinn PATH"
}

read_token() {
    local token=""
    if [[ "$READ_STDIN" -eq 1 ]]; then
        IFS= read -r token || true
    else
        [[ -t 0 ]] || die "stdin is not a terminal; use --stdin to pipe a token from a password manager"
        printf 'Azure DevOps PAT for configured organization: ' >&2
        IFS= read -r -s token
        printf '\n' >&2
    fi
    [[ -n "$token" ]] || die "empty token; refusing to update credential"
    printf '%s' "$token"
}

neutralize_env_files() {
    [[ "$NEUTRALIZE_ENV" -eq 1 ]] || return 0
    local files=(
        ".env"
        "$HOME/.zshrc"
        "$HOME/.zprofile"
        "$HOME/.bashrc"
        "$HOME/.bash_profile"
        "$HOME/.profile"
    )
    python3 - "${files[@]}" <<'PY'
import os
import pathlib
import re
import stat
import sys
import tempfile

paths = [pathlib.Path(p).expanduser() for p in sys.argv[1:]]
pattern = re.compile(r'^([ \t]*)(export[ \t]+)?(AZURE_DEVOPS_EXT_PAT(?:_[A-Z0-9_]+)?)[ \t]*=')
for path in paths:
    if not path.exists():
        continue
    metadata = path.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        print(f'refusing to rewrite non-regular environment file: {path}', file=sys.stderr)
        continue
    original = path.read_text(errors='strict')
    changed = False
    out = []
    for line in original.splitlines(keepends=True):
        stripped = line.lstrip()
        match = pattern.match(line)
        if stripped.startswith('#') or match is None:
            out.append(line)
            continue
        newline = '\n' if line.endswith('\n') else ''
        variable = match.group(3)
        out.append(f'# {variable} removed by update-azdo-token.sh; credential is in the platform secure store{newline}')
        changed = True
    if changed:
        fd, temporary = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
        try:
            os.fchmod(fd, stat.S_IMODE(metadata.st_mode))
            with os.fdopen(fd, 'w') as stream:
                stream.write(''.join(out))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise
        print(f'neutralized active Azure DevOps PAT environment assignment(s) in {path}', file=sys.stderr)
PY
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --org)
            [[ $# -ge 2 ]] || die "--org requires a URL"
            ORG_URL="$2"
            shift 2
            ;;
        --project)
            [[ $# -ge 2 ]] || die "--project requires a project name"
            PROJECT="$2"
            shift 2
            ;;
        --check)
            RUN_CHECK=1
            shift
            ;;
        --stdin)
            READ_STDIN=1
            shift
            ;;
        --no-neutralize-env)
            NEUTRALIZE_ENV=0
            shift
            ;;
        --jarvinn)
            [[ $# -ge 2 ]] || die "--jarvinn requires a path"
            JARVINN_BIN="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown argument: $1"
            ;;
    esac
done

[[ -n "$ORG_URL" ]] || die "--org URL is required"
[[ "$ORG_URL" == https://dev.azure.com/* ]] || die "--org must look like https://dev.azure.com/<org>"
JARVINN_BIN="$(find_jarvinn)"

TOKEN="$(read_token)"
printf '%s' "$TOKEN" | "$JARVINN_BIN" auth set "$ORG_URL" --input - >/dev/null
TOKEN=""
unset TOKEN

neutralize_env_files

printf 'stored Azure DevOps credential in the platform secure store\n' >&2
"$JARVINN_BIN" auth list | grep -Fq "$ORG_URL" || die "stored credential was not listed by jarvinn"

if [[ "$RUN_CHECK" -eq 1 ]]; then
    [[ -n "$PROJECT" ]] || die "--check requires --project NAME"
    "$JARVINN_BIN" ops ci azdo list --org "$ORG_URL" --project "$PROJECT" --limit 1 >/dev/null
    printf 'read-only Azure DevOps credential check passed for the configured project\n' >&2
fi

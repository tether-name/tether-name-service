#!/usr/bin/env bash
set -euo pipefail
umask 077
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
work_dir="$(mktemp -d)"
created_local_fixture=false
local_credentials=src/main/resources/tether-name-firebase-adminsdk.json
cleanup() {
  rm -rf "$work_dir"
  if [[ "$created_local_fixture" == true ]]; then rm -f "$local_credentials"; fi
}
trap cleanup EXIT
if [[ ! -e "$local_credentials" ]]; then
  printf '%s\n' '{"synthetic":"local-file-must-not-enter-any-jar"}' > "$local_credentials"
  created_local_fixture=true
fi
export SERVER_SECRETS_FILE="$work_dir/runtime-secrets.json"
gradle_args=(jar buildFatJar --no-build-cache --no-configuration-cache --no-daemon --console=plain '-Dorg.gradle.jvmargs=-Xmx3072M -Dfile.encoding=UTF-8')
write_fixture() {
  FIXTURE_VERSION="$1" python3 - <<'PY'
import base64,json,os
from pathlib import Path
version=os.environ['FIXTURE_VERSION']
values={name:f'synthetic-{name}-{version}' for name in ('ADMIN_SECRET','RESEND_API_KEY','SESSION_SECRET')}
values['SESSION_SECRET'] += '-"quoted"-\\-\n-é '
values['FIREBASE_SERVICE_ACCOUNT']=base64.b64encode(json.dumps({'type':'service_account','project_id':'tether-name','client_email':'synthetic@example.test','private_key':'synthetic-ci-key-'+version}).encode()).decode()
Path(os.environ['SERVER_SECRETS_FILE']).write_text(json.dumps(values))
PY
}
check_archives() {
  EXPECT_BUNDLE="$1" python3 - <<'PY'
import json,os
from pathlib import Path
from zipfile import ZipFile
jars=list(Path('build/libs').glob('*.jar'))
fat=[p for p in jars if p.name.endswith('-all.jar')]
plain=[p for p in jars if p not in fat]
assert len(fat)==1 and plain, 'Expected server fat and ordinary JARs'
resource='tether-runtime-secrets.json'
local='tether-name-firebase-adminsdk.json'
with ZipFile(fat[0]) as jar:
    names=jar.namelist()
    assert local not in names, 'Local credentials leaked into server JAR'
    if os.environ['EXPECT_BUNDLE']=='true':
        assert names.count(resource)==1, 'Expected exactly one credential bundle'
        assert json.loads(jar.read(resource))==json.loads(Path(os.environ['SERVER_SECRETS_FILE']).read_text()), 'Bundled values changed'
    else:
        assert resource not in names, 'Ordinary rebuild retained production credentials'
for path in plain:
    with ZipFile(path) as jar:
        assert resource not in jar.namelist() and local not in jar.namelist(), 'Ordinary JAR contains credentials'
for name in (resource,local):
    assert not (Path('build/resources/main')/name).exists(), 'Ordinary resource output contains credentials'
PY
}
write_fixture v1
./gradlew "${gradle_args[@]}" -PembedServerSecrets=true
check_archives true
write_fixture v2
./gradlew "${gradle_args[@]}" -PembedServerSecrets=true
check_archives true
./gradlew "${gradle_args[@]}"
check_archives false
rm "$SERVER_SECRETS_FILE"
if ./gradlew "${gradle_args[@]}" -PembedServerSecrets=true >"$work_dir/missing-input.log" 2>&1; then
  echo 'Embedding unexpectedly succeeded without its input' >&2
  exit 1
fi
FAILURE_LOG="$work_dir/missing-input.log" python3 - <<'PY'
import os
from pathlib import Path
text=Path(os.environ['FAILURE_LOG']).read_text()
assert 'serverSecretsFile' in text or 'SERVER_SECRETS_FILE' in text, 'Missing-input build failed for an unrelated reason'
PY
echo 'Private server packaging, changed input, opt-out, isolation, and missing-input checks passed.'

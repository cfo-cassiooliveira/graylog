#!/usr/bin/env bash
# Teste do generate-env.sh (spec 002 do workspace-grafana): segredos do input OpenTelemetry (token e chave TLS) no .env,
# certs/ só com arquivos públicos e legíveis pelo provisioner (nobody), idempotência, renovação do certificado sem trocar
# o token, migração de um .env antigo e limpeza da pasta de trabalho (com a chave da CA) quando o openssl falha.
# Roda numa cópia descartável do script: não toca no .env nem em certs/ do projeto e nunca exibe valores.
# Uso: ./scripts/test-generate-env.sh [caminho do generate-env.sh, padrão scripts/generate-env.sh]
set -euo pipefail

cd "$(dirname "$0")/.."
SCRIPT="${1:-scripts/generate-env.sh}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT
fail=0

ok() { echo "OK   $*"; }
bad() { echo "FALHA $*"; fail=1; }
# check "<descrição>" <comando...>: OK se o comando sair com 0.
check() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi; }

# Prepara um projeto descartável com o script sob teste; devolve o caminho.
new_project() {
  local dir="$SANDBOX/$1"
  mkdir -p "$dir/scripts"
  cp "$SCRIPT" "$dir/scripts/generate-env.sh"
  chmod +x "$dir/scripts/generate-env.sh"
  echo "$dir"
}
run_generate() { (cd "$1" && ./scripts/generate-env.sh) >/dev/null 2>&1; }
env_value() { grep -m1 "^$2=" "$1/.env" | cut -d= -f2-; }
hash_of() { sha256sum "$@" | cut -d' ' -f1 | tr '\n' ' '; }
env_hash() { env_value "$1" "$2" | sha256sum | cut -d' ' -f1; }
# Chave do .env (base64) e certificado do input formam um par: mesma chave pública.
key_matches_cert() {
  [[ "$(env_value "$1" OTEL_INPUT_TLS_KEY | base64 -d | openssl pkey -pubout 2>/dev/null)" == \
     "$(openssl x509 -in "$1/certs/otel-input.pem" -noout -pubkey)" ]]
}
no_leftovers() { ! compgen -G "$1/.certs-work.*" >/dev/null && ! compgen -G "$1/.env.tmp.*" >/dev/null; }
# Permissões POSIX só são verificáveis fora do NTFS (o Git Bash no Windows não as aplica).
posix_mode() { [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]] || [[ "$(stat -c %a "$1")" == "$2" ]]; }
modes_ok() {
  posix_mode "$1/.env" 600 && posix_mode "$1/certs" 755 \
    && posix_mode "$1/certs/otel-ca.pem" 644 && posix_mode "$1/certs/otel-input.pem" 644
}
only_public_certs() { [[ "$(ls "$1/certs" | tr '\n' ' ')" == "otel-ca.pem otel-input.pem " ]]; }
cert_valid() {
  openssl verify -CAfile "$1/certs/otel-ca.pem" -purpose sslserver "$1/certs/otel-input.pem" \
    && openssl x509 -in "$1/certs/otel-input.pem" -noout -ext subjectAltName | grep -q 'DNS:graylog'
}
has_vars() { grep -q '^OTEL_INPUT_TOKEN=.' "$1/.env" && grep -q '^OTEL_INPUT_TLS_KEY=.' "$1/.env"; }

echo "== 1) .env novo"
p="$(new_project fresh)"
check "gera o .env e certs/ (exit 0)" run_generate "$p"
check ".env com OTEL_INPUT_TOKEN e OTEL_INPUT_TLS_KEY preenchidos" has_vars "$p"
check "certs/ só com a CA e o certificado do input (chave privada fora de certs/)" only_public_certs "$p"
check "chave do .env forma par com o certificado do input" key_matches_cert "$p"
check "certificado do input assinado pela CA local, para DNS:graylog e uso de servidor" cert_valid "$p"
check "sem pasta de trabalho nem arquivo temporário do .env" no_leftovers "$p"
check "permissões: .env 600, certs/ 755, certificados 644 (Linux/WSL)" modes_ok "$p"

echo "== 2) segunda execução"
before="$(hash_of "$p/.env" "$p/certs/"*)"
check "roda de novo (exit 0)" run_generate "$p"
check "nada muda: .env e certs/ idênticos" test "$(hash_of "$p/.env" "$p/certs/"*)" == "$before"

echo "== 3) renovação: certs/ apagado"
token_before="$(env_hash "$p" OTEL_INPUT_TOKEN)"
key_before="$(env_hash "$p" OTEL_INPUT_TLS_KEY)"
cert_before="$(hash_of "$p/certs/otel-input.pem")"
rm -rf "$p/certs"
check "gera certs/ de novo (exit 0)" run_generate "$p"
check "certificado novo" test "$(hash_of "$p/certs/otel-input.pem")" != "$cert_before"
check "chave trocada no .env, numa linha só" \
  bash -c "[[ \$(grep -c '^OTEL_INPUT_TLS_KEY=' '$p/.env') == 1 ]] && [[ \$(grep -m1 '^OTEL_INPUT_TLS_KEY=' '$p/.env' | cut -d= -f2- | sha256sum | cut -d' ' -f1) != '$key_before' ]]"
check "chave nova forma par com o certificado novo" key_matches_cert "$p"
check "token mantido (o Collector do workspace-grafana não precisa mudar)" test "$(env_hash "$p" OTEL_INPUT_TOKEN)" == "$token_before"
check "permissões mantidas depois de reescrever o .env" modes_ok "$p"

echo "== 4) .env antigo (sem as variáveis do OpenTelemetry) e chave em arquivo de versão anterior"
q="$(new_project legacy)"
printf 'GRAYLOG_PASSWORD_SECRET=x\nLOG_RETENTION_DAYS=30\n' > "$q/.env"
mkdir -p "$q/certs" && touch "$q/certs/otel-input-key.pem"
check "completa o .env antigo (exit 0)" run_generate "$q"
check "demais variáveis preservadas" bash -c "grep -qx 'GRAYLOG_PASSWORD_SECRET=x' '$q/.env' && grep -qx 'LOG_RETENTION_DAYS=30' '$q/.env'"
check "token e chave acrescentados" has_vars "$q"
check "chave em arquivo antigo removida de certs/" test ! -e "$q/certs/otel-input-key.pem"

echo "== 5) openssl falha no meio (regressão: a pasta com a chave da CA ficava no disco)"
r="$(new_project broken)"
printf 'GRAYLOG_PASSWORD_SECRET=x\nOTEL_INPUT_TOKEN=y\n' > "$r/.env"
mkdir -p "$SANDBOX/bin"
printf '#!/usr/bin/env bash\n[[ "$1" == x509 ]] && exit 1\nexec "%s" "$@"\n' "$(command -v openssl)" > "$SANDBOX/bin/openssl"
chmod +x "$SANDBOX/bin/openssl"
env_before="$(hash_of "$r/.env")"
if (cd "$r" && PATH="$SANDBOX/bin:$PATH" ./scripts/generate-env.sh) >/dev/null 2>&1; then
  bad "falha propagada (exit diferente de 0)"
else
  ok "falha propagada (exit diferente de 0)"
fi
check "nenhuma pasta de trabalho (chave da CA) nem temporário deixado" no_leftovers "$r"
check ".env intacto e certs/ não criado" bash -c "[[ '$(hash_of "$r/.env")' == '$env_before' && ! -e '$r/certs' ]]"

if [[ $fail -eq 0 ]]; then echo "generate-env: APROVADO"; else echo "generate-env: REPROVADO"; exit 1; fi

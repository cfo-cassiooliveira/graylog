#!/usr/bin/env bash
# Gera o .env local com segredos aleatórios (nunca versionado). Não sobrescreve um .env existente.
# Uso: ./scripts/generate-env.sh            (mostra onde está a senha do admin, sem imprimi-la)
set -euo pipefail

cd "$(dirname "$0")/.."

random() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "$1"; }

# Troca (ou acrescenta) uma variável do .env sem exibir o valor; o arquivo continua 0600 (Linux/WSL).
set_env_var() {
  local tmp
  tmp="$(mktemp ./.env.tmp.XXXXXX)"
  grep -v "^$1=" .env > "$tmp" || true
  printf '%s=%s\n' "$1" "$2" >> "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" .env
}

# TLS do input "OpenTelemetry gRPC (Claude Code)": CA local de uso único + certificado do host "graylog" (nome na rede
# observability). Em certs/ (fora do git) fica só o que é público: a CA, que o Collector do workspace-grafana monta, e o
# certificado do input. A chave do input é segredo e vai para o .env (OTEL_INPUT_TLS_KEY, PEM em base64), como o token:
# o provisioner roda como "nobody" e não leria um arquivo 0600 do usuário do host. A chave da CA é apagada logo depois
# de assinar: renovar é apagar certs/ e rodar este script (depois o provisioner e o Collector do workspace-grafana).
ensure_otel_certs() {
  local dir=certs
  if [[ -f "$dir/otel-ca.pem" && -f "$dir/otel-input.pem" ]] && grep -q '^OTEL_INPUT_TLS_KEY=.' .env; then
    echo "certs/ e OTEL_INPUT_TLS_KEY já existem; certificados do input OpenTelemetry mantidos."
    return 0
  fi
  # Pasta de trabalho relativa: com MSYS_NO_PATHCONV o Git Bash também deixaria de converter um caminho /tmp/...
  # Global e limpa no EXIT: com set -e, uma falha do openssl encerra o script sem disparar um trap RETURN, e a chave
  # da CA ficaria no disco.
  CERTS_WORK="$(mktemp -d ./.certs-work.XXXXXX)"
  trap 'rm -rf "${CERTS_WORK:-}"' EXIT
  local work="$CERTS_WORK"
  # MSYS_NO_PATHCONV: no Git Bash, "-subj /CN=..." viraria caminho do Windows.
  MSYS_NO_PATHCONV=1 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
    -subj "/CN=workspace-local-otel-ca" -keyout "$work/ca-key.pem" -out "$work/otel-ca.pem" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/otel-input-key.pem" 2>/dev/null
  MSYS_NO_PATHCONV=1 openssl req -new -key "$work/otel-input-key.pem" -subj "/CN=graylog" -out "$work/otel-input.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:graylog\n' > "$work/ext.cnf"
  openssl x509 -req -in "$work/otel-input.csr" -CA "$work/otel-ca.pem" -CAkey "$work/ca-key.pem" -CAcreateserial \
    -days 825 -sha256 -extfile "$work/ext.cnf" -out "$work/otel-input.pem" 2>/dev/null
  # Chave primeiro no .env: se algo falhar depois, certs/ fica incompleto e a próxima execução gera tudo de novo.
  set_env_var OTEL_INPUT_TLS_KEY "$(base64 -w0 "$work/otel-input-key.pem")"
  # 0755 explícito (o caminho do .env novo usa umask 077): o provisioner (nobody) e o Collector leem esta pasta.
  mkdir -p "$dir"
  chmod 0755 "$dir"
  install -m 0644 "$work/otel-ca.pem" "$dir/otel-ca.pem"
  install -m 0644 "$work/otel-input.pem" "$dir/otel-input.pem"
  # Chave em arquivo de versões anteriores deste script: agora ela fica só no .env.
  rm -f "$dir/otel-input-key.pem"
  echo "certs/ criado: CA local e certificado do input OpenTelemetry (DNS:graylog, 825 dias; chave da CA descartada); chave do input em OTEL_INPUT_TLS_KEY no .env (valor não exibido)."
}

if [[ -f .env ]]; then
  # Não sobrescreve o .env, mas completa o token do input OpenTelemetry se ele faltar (.env anterior à spec 002 do
  # workspace-grafana). Os demais segredos ficam como estão.
  if ! grep -q '^OTEL_INPUT_TOKEN=.' .env; then
    printf '\n# Bearer token do input "OpenTelemetry gRPC (Claude Code)"; o workspace-grafana copia o mesmo valor.\nOTEL_INPUT_TOKEN=%s\n' "$(random 48)" >> .env
    echo ".env já existia; OTEL_INPUT_TOKEN acrescentado (valor não exibido)."
  else
    echo ".env já existe; segredos mantidos. Apague-o para gerar novos segredos."
  fi
  ensure_otel_certs
  exit 0
fi

admin_password="$(random 24)"
# O Graylog recebe só o SHA-256 da senha do admin; a senha em texto fica no .env para o provisionamento.
admin_sha2="$(printf '%s' "$admin_password" | sha256sum | cut -d' ' -f1)"

umask 077
cat > .env <<EOF
# Gerado por scripts/generate-env.sh em $(date -u +%Y-%m-%dT%H:%M:%SZ). NUNCA versione este arquivo.
GRAYLOG_PASSWORD_SECRET=$(random 96)
GRAYLOG_ROOT_PASSWORD=${admin_password}
GRAYLOG_ROOT_PASSWORD_SHA2=${admin_sha2}
MONGODB_PASSWORD=$(random 32)
GRAYLOG_TIMEZONE=America/Sao_Paulo
LOG_RETENTION_DAYS=30
OPENSEARCH_HEAP=1g
# Bearer token do input "OpenTelemetry gRPC (Claude Code)"; o workspace-grafana copia o mesmo valor.
OTEL_INPUT_TOKEN=$(random 48)
EOF

ensure_otel_certs
echo ".env criado. Usuário da UI: admin — senha em GRAYLOG_ROOT_PASSWORD no .env."

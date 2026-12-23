#!/usr/bin/env bash
# Provisionamento idempotente do Graylog pela API REST: inputs GELF, index set com retenção, streams,
# pipeline de enriquecimento (com mascaramento de dados pessoais) e definições de alerta.
# Configuração como código: o que é feito só pela UI não é versionado nem se reproduz numa stack nova.
# Pode rodar a cada "docker compose up". O recurso é identificado pelo título: regras de pipeline e o pipeline são
# regravados; regras de stream e alertas, quando divergem; inputs e index sets existentes não são alterados (mudar
# LOG_RETENTION_DAYS não atinge um index set já criado). Custo: renomear um título cria outro recurso e deixa o antigo.
set -euo pipefail

: "${GRAYLOG_URL:?GRAYLOG_URL is required}"
: "${GRAYLOG_ADMIN_USER:?GRAYLOG_ADMIN_USER is required}"
: "${GRAYLOG_ADMIN_PASSWORD:?GRAYLOG_ADMIN_PASSWORD is required}"
RETENTION_DAYS="${LOG_RETENTION_DAYS:-30}"
# Certificado e chave do input OpenTelemetry (montados só para leitura a partir de certs/).
OTEL_TLS_DIR="${OTEL_TLS_DIR:-/certs}"
DEFAULT_STREAM_ID="000000000000000000000001"
RULES_DIR="/provisioning/rules"

# ---------------------------------------------------------------- utilitários HTTP
api() {
  local method="$1" path="$2" body="${3:-}"
  local args=(-sS --fail-with-body -u "${GRAYLOG_ADMIN_USER}:${GRAYLOG_ADMIN_PASSWORD}"
    -H "X-Requested-By: provisioner" -H "Accept: application/json" -X "$method")
  if [[ -n "$body" ]]; then
    args+=(-H "Content-Type: application/json" --data "$body")
  fi
  # Com --fail-with-body o corpo do erro sai no stdout: vai para o stderr, senão quem descarta o retorno (>/dev/null)
  # esconde o motivo (ex.: 400 com o erro de sintaxe de uma regra de pipeline).
  local response
  if ! response="$(curl "${args[@]}" "${GRAYLOG_URL}/api${path}")"; then
    echo "[provision] ${method} ${path} failed: ${response}" >&2
    return 1
  fi
  printf '%s\n' "$response"
}

# Mensagens vão para o stderr: o stdout das funções é usado para devolver ids.
log() { echo "[provision] $*" >&2; }

wait_for_graylog() {
  for _ in $(seq 1 60); do
    # lbstatus responde text/plain (não JSON), por isso não usa o helper "api".
    if curl -fsS -u "${GRAYLOG_ADMIN_USER}:${GRAYLOG_ADMIN_PASSWORD}" "${GRAYLOG_URL}/api/system/lbstatus" 2>/dev/null | grep -q ALIVE; then
      return 0
    fi
    sleep 5
  done
  echo "Graylog API did not become available" >&2
  exit 1
}

# ---------------------------------------------------------------- inputs GELF
# Uso: ensure_input "Título" <tipo> [porta, padrão 12201]
ensure_input() {
  local title="$1" type="$2" port="${3:-12201}"
  local id created=false state
  id="$(api GET /system/inputs | jq -r --arg t "$title" '.inputs[] | select(.title == $t) | .id' | head -1)"
  if [[ -z "$id" ]]; then
    created=true
    id="$(api POST /system/inputs "$(jq -nc --arg t "$title" --arg type "$type" --argjson port "$port" '{
      title: $t, type: $type, global: true,
      configuration: { bind_address: "0.0.0.0", port: $port, recv_buffer_size: 1048576,
                       decompress_size_limit: 8388608, max_message_size: 2097152,
                       use_null_delimiter: true, tcp_keepalive: true, number_worker_threads: 4 } }')" | jq -r '.id')"
    log "input created: ${title}"
  fi
  # O Graylog sobe o input de forma assíncrona. Um segundo start no meio do caminho deixa o GELF TCP quebrado (aceita
  # a conexão e descarta a mensagem): espera o estado assentar e só inicia o input que estiver de fato parado.
  for _ in $(seq 1 15); do
    state="$(input_state "$id")"
    [[ "$state" == "RUNNING" ]] && return 0
    [[ "$state" == "STARTING" || ( "$created" == "true" && "$state" == "NONE" ) ]] || break
    sleep 2
  done
  api PUT "/system/inputstates/${id}" >/dev/null
  log "input started: ${title} (state was ${state})"
}

input_state() {
  api GET /system/inputstates | jq -r --arg id "$1" '[.states[] | select(.id == $id) | .state][0] // "NONE"'
}

# Input OpenTelemetry (gRPC, só logs) da telemetria do Claude Code (spec 002 do ../workspace-grafana): recebe só do
# OpenTelemetry Collector, pela rede "observability", sem porta publicada no host. TLS (certificado de certs/, gerado
# pelo generate-env.sh) e bearer token obrigatórios. O throttling faz o Graylog parar de ler com a fila interna cheia
# em vez de descartar; o Collector tenta de novo, com a fila em disco. Diferente dos demais inputs, este é
# sincronizado quando o certificado muda (renovação de certificado e token juntos).
# Uso: ensure_otel_input "Título" [porta, padrão 4317]
ensure_otel_input() {
  local title="$1" port="${2:-4317}" id state created=false cert_b64 key_b64 config current
  : "${OTEL_INPUT_TOKEN:?OTEL_INPUT_TOKEN is required}" "${OTEL_INPUT_TLS_KEY:?OTEL_INPUT_TLS_KEY is required}"
  # TLS obrigatório: o Collector só envia o bearer token com transporte cifrado. O Graylog espera o PEM em base64:
  # o certificado (público) vem de certs/ e a chave (segredo) já chega em base64 pelo .env.
  cert_b64="$(base64 -w0 "${OTEL_TLS_DIR}/otel-input.pem")"
  key_b64="$OTEL_INPUT_TLS_KEY"
  config="$(jq -nc --argjson port "$port" --arg token "$OTEL_INPUT_TOKEN" --arg cert "$cert_b64" --arg key "$key_b64" '{
    bind_address: "0.0.0.0", port: $port, bearer_token: $token, insecure: false, tls_cert: $cert, tls_key: $key,
    throttling_allowed: true, max_inbound_msg_size: 4194304 }')"
  id="$(api GET /system/inputs | jq -r --arg t "$title" '.inputs[] | select(.title == $t) | .id' | head -1)"
  if [[ -z "$id" ]]; then
    created=true
    id="$(api POST /system/inputs "$(jq -nc --arg t "$title" --argjson c "$config" '{
      title: $t, type: "org.graylog.inputs.otel.OTelGrpcInput", global: true, configuration: $c }')" | jq -r '.id')"
    log "input created: ${title}"
  else
    # Sincroniza quando o certificado ou o TLS divergem. A chave e o token voltam cifrados da API e não dá para
    # compará-los: por isso token e certificado são renovados juntos (generate-env.sh), e o certificado novo dispara a
    # atualização com o token atual.
    current="$(api GET "/system/inputs/${id}" | jq -c '{insecure: .attributes.insecure, tls_cert: .attributes.tls_cert, port: .attributes.port}')"
    if [[ "$current" != "$(jq -nc --argjson port "$port" --arg cert "$cert_b64" '{insecure: false, tls_cert: $cert, port: $port}')" ]]; then
      api PUT "/system/inputs/${id}" "$(jq -nc --arg t "$title" --argjson c "$config" '{
        title: $t, type: "org.graylog.inputs.otel.OTelGrpcInput", global: true, configuration: $c }')" >/dev/null
      created=true
      log "input updated: ${title} (TLS certificate or settings changed)"
    fi
  fi
  for _ in $(seq 1 15); do
    state="$(input_state "$id")"
    [[ "$state" == "RUNNING" ]] && return 0
    [[ "$state" == "STARTING" || ( "$created" == "true" && "$state" == "NONE" ) ]] || break
    sleep 2
  done
  api PUT "/system/inputstates/${id}" >/dev/null
  log "input started: ${title} (state was ${state})"
}

# ---------------------------------------------------------------- index set
ensure_index_set() {
  local title="$1" prefix="$2" description="$3"
  local id
  id="$(api GET /system/indices/index_sets | jq -r --arg t "$title" '.index_sets[] | select(.title == $t) | .id' | head -1)"
  if [[ -z "$id" ]]; then
    # Parte do index set padrão e ajusta título, prefixo e retenção: mantém no mínimo N dias e apaga até N+5 (LGPD).
    local body
    body="$(api GET /system/indices/index_sets | jq -c --arg t "$title" --arg p "$prefix" --arg d "$description" --arg min "P${RETENTION_DAYS}D" \
      --arg max "P$((RETENTION_DAYS + 5))D" '
      .index_sets[] | select(.default == true)
      | del(.id, .default, .can_be_default) | .title = $t | .index_prefix = $p
      | .description = $d
      | .creation_date = (now | todate)
      | .rotation_strategy.index_lifetime_min = $min | .rotation_strategy.index_lifetime_max = $max
      | .data_tiering.index_lifetime_min = $min | .data_tiering.index_lifetime_max = $max')"
    id="$(api POST /system/indices/index_sets "$body" | jq -r '.id')"
    log "index set created: ${title} (retention ${RETENTION_DAYS} days)"
  fi
  echo "$id"
}

# ---------------------------------------------------------------- tipos de campo
# Fixa o tipo de campos de um index set (mapeamento customizado), em vez de depender do primeiro valor recebido em cada
# índice: um índice novo que inferisse texto quebraria as somas do dashboard sem aviso. Só grava o que diverge e, se
# mudou algo, rotaciona o índice ativo uma vez para o tipo valer já (o índice antigo segue com o tipo que tinha).
# Uso: ensure_field_types <id do index set> campo=tipo ...   (tipos: long, double, string, boolean, date, ip...)
ensure_field_types() {
  local index_set="$1" pair field type current changed=false
  shift
  for pair in "$@"; do
    field="${pair%%=*}" type="${pair#*=}"
    current="$(api GET "/system/indices/index_sets/types/${index_set}?query=${field}&per_page=50" \
      | jq -r --arg f "$field" '.elements[] | select(.field_name == $f) | "\(.type)/\(.origin)"')"
    [[ "$current" == "${type}/OVERRIDDEN_INDEX" ]] && continue
    api PUT /system/indices/mappings "$(jq -nc --arg i "$index_set" --arg f "$field" --arg t "$type" \
      '{index_sets: [$i], field: $f, type: $t, rotate: false}')" >/dev/null
    log "field type set: ${field}=${type}"
    changed=true
  done
  if [[ "$changed" == "true" ]]; then
    api POST "/cluster/deflector/${index_set}/cycle" >/dev/null
    log "index set rotated after field type change: ${index_set}"
  fi
}

# ---------------------------------------------------------------- streams
# Uso: ensure_stream "Título" "Descrição" <index_set_id> <remove_from_default:true|false> '<rules-json-array>'
ensure_stream() {
  local title="$1" description="$2" index_set="$3" remove="$4" rules="$5"
  local id
  id="$(api GET /streams | jq -r --arg t "$title" '.streams[] | select(.title == $t) | .id' | head -1)"
  if [[ -z "$id" ]]; then
    # Graylog 7: criação de entidades compartilháveis vai embrulhada em {"entity": ...}.
    id="$(api POST /streams "$(jq -nc --arg t "$title" --arg d "$description" --arg i "$index_set" \
      --argjson r "$remove" --argjson rules "$rules" '{ entity: {
        title: $t, description: $d, index_set_id: $i, matching_type: "AND",
        remove_matches_from_default_stream: $r, rules: $rules } }')" | jq -r '.stream_id')"
    log "stream created: ${title}"
  else
    sync_stream_rules "$id" "$title" "$rules"
  fi
  if api GET "/streams/${id}" | jq -e '.disabled == true' >/dev/null; then
    api POST "/streams/${id}/resume" >/dev/null
    log "stream resumed: ${title}"
  fi
  echo "$id"
}

# Mantém as regras de um stream existente iguais às do script (sem isso, mudanças aqui nunca chegariam ao Graylog).
# Só regrava quando há diferença. Custo: apaga e recria as regras; o roteamento fica inconsistente nesse intervalo.
sync_stream_rules() {
  local id="$1" title="$2" desired="$3"
  local normalize='map({field, type, value, inverted}) | sort_by(.field, .type, .value, .inverted)'
  local current
  current="$(api GET "/streams/${id}" | jq -c ".rules | ${normalize}")"
  if [[ "$current" == "$(jq -c "$normalize" <<<"$desired")" ]]; then
    return 0
  fi
  for rule_id in $(api GET "/streams/${id}" | jq -r '.rules[].id'); do
    api DELETE "/streams/${id}/rules/${rule_id}" >/dev/null
  done
  jq -c '.[]' <<<"$desired" | while read -r rule; do
    api POST "/streams/${id}/rules" "$rule" >/dev/null
  done
  log "stream rules updated: ${title}"
}

# Regra de stream: tipos do Graylog — 1 igual, 2 regex, 3 maior que, 4 menor que, 5 campo presente.
# 4º parâmetro opcional "true" inverte a regra (ex.: NÃO ser evento do navegador).
stream_rule() {
  jq -nc --arg f "$1" --argjson t "$2" --arg v "$3" --argjson i "${4:-false}" '{field: $f, type: $t, value: $v, inverted: $i}'
}

# ---------------------------------------------------------------- pipeline
rule_title() { sed -n 's/^rule "\(.*\)"$/\1/p' <<<"$1" | head -1; }

# Uso: ensure_rule "<código da regra>" — cria ou atualiza (pelo título) a regra de pipeline.
ensure_rule() {
  local source="$1"
  local title id
  title="$(rule_title "$source")"
  id="$(api GET /system/pipelines/rule | jq -r --arg t "$title" '.[] | select(.title == $t) | .id' | head -1)"
  local body
  body="$(jq -nc --arg s "$source" --arg t "$title" '{title: $t, source: $s, description: $t}')"
  if [[ -z "$id" ]]; then
    api POST /system/pipelines/rule "$body" >/dev/null
    log "pipeline rule created: ${title}"
  else
    # Mantém a regra sincronizada com o arquivo versionado.
    api PUT "/system/pipelines/rule/${id}" "$(jq -c --arg id "$id" '. + {id: $id}' <<<"$body")" >/dev/null
  fi
}

# Uso: render_rule <modelo> <campo> — o código da regra do modelo para um campo: troca __FIELD__ pelo campo e
# __REPLACE_IN_TEXT_FIELDS__ pela troca do valor mascarado em cada campo de LGPD_TEXT_FIELDS.
render_rule() {
  local template="$1" field="$2" text rule_text text_lines=""
  # O nome entra no código da regra: só identificador simples (sem aspas, espaços ou pontos).
  for text in "$field" "${LGPD_TEXT_FIELDS[@]}"; do
    [[ "$text" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "invalid field name for LGPD rule: ${text}" >&2; exit 1; }
  done
  for text in "${LGPD_TEXT_FIELDS[@]}"; do
    text_lines+="  set_field(\"${text}\", regex_replace(pattern: search_pattern, value: to_string(\$message.${text}), replacement: masked_text));"$'\n'
  done
  rule_text="$(<"$template")"
  rule_text="${rule_text//__FIELD__/${field}}"
  rule_text="${rule_text//__REPLACE_IN_TEXT_FIELDS__/${text_lines%$'\n'}}"
  printf '%s\n' "$rule_text"
}

# Uso: remove_stale_rules "<prefixo>" <títulos a manter...> — apaga regras com o prefixo que saíram do script
# (ex.: campo removido da lista LGPD). Só depois de o pipeline deixar de usá-las.
remove_stale_rules() {
  local prefix="$1"; shift
  local keep id title
  keep="$(printf '%s\n' "$@" | jq -R . | jq -sc .)"
  api GET /system/pipelines/rule | jq -r --arg p "$prefix" --argjson keep "$keep" \
    '.[] | select((.title | startswith($p)) and (.title as $t | $keep | any(.[]; . == $t) | not)) | "\(.id)\t\(.title)"' \
    | while IFS=$'\t' read -r id title; do
        api DELETE "/system/pipelines/rule/${id}" >/dev/null
        log "stale pipeline rule removed: ${title}"
      done
}

ensure_pipeline() {
  local title="$1" source="$2"
  local id
  id="$(api GET /system/pipelines/pipeline | jq -r --arg t "$title" '.[] | select(.title == $t) | .id' | head -1)"
  local body
  body="$(jq -nc --arg t "$title" --arg s "$source" '{title: $t, description: $t, source: $s}')"
  if [[ -z "$id" ]]; then
    id="$(api POST /system/pipelines/pipeline "$body" | jq -r '.id')"
    log "pipeline created: ${title}"
  else
    api PUT "/system/pipelines/pipeline/${id}" "$(jq -c --arg id "$id" '. + {id: $id}' <<<"$body")" >/dev/null
  fi
  echo "$id"
}

# Por padrão o roteamento de streams (Message Filter Chain) roda antes do Pipeline Processor; invertemos para
# que os campos criados no pipeline (ex.: service_name do Docker) já estejam disponíveis para as regras dos streams.
ensure_pipeline_before_streams() {
  local config reordered
  config="$(api GET /system/messageprocessors/config)"
  reordered="$(jq -c '
    (.processor_order | map(select(.class_name | test("Pipeline")))) as $pipeline
    | (.processor_order | map(select(.class_name | test("Pipeline") | not))) as $others
    | ($others | map(.class_name) | index("org.graylog2.messageprocessors.MessageFilterChainProcessor")) as $filter
    | .processor_order = ($others[:$filter] + $pipeline + $others[$filter:])' <<<"$config")"
  if [[ "$(jq -c '.processor_order' <<<"$config")" != "$(jq -c '.processor_order' <<<"$reordered")" ]]; then
    api PUT /system/messageprocessors/config "$reordered" >/dev/null
    log "processing order: pipeline before stream routing"
  fi
}

# ---------------------------------------------------------------- alertas (event definitions)
# Uso: ensure_event "Título" "Descrição" <prioridade 1-3> <stream_id> "<query>" <limiar> <janela_min> [campo de agrupamento]
# Com o campo de agrupamento, o limiar vale para cada valor dele (ex.: por investigador), não para o total.
# Alerta divergente é apagado e recriado, e perde ajustes feitos pela UI. A comparação cobre consulta, stream, limiar,
# janela e agrupamento: mudar só descrição ou prioridade aqui não atualiza um alerta existente.
# Nenhuma notificação externa é configurada: o disparo aparece na tela de alertas do Graylog.
ensure_event() {
  local title="$1" description="$2" priority="$3" stream="$4" query="$5" threshold="$6" window_min="$7" group_by="${8:-}"
  local existing group_json
  group_json="$(jq -nc --arg g "$group_by" 'if $g == "" then [] else [$g] end')"
  existing="$(api GET "/events/definitions?per_page=200" | jq -c --arg t "$title" '[.event_definitions[] | select(.title == $t)][0] // empty')"
  if [[ -n "$existing" ]]; then
    # Já existe com a mesma consulta/stream/limiar/janela/agrupamento: nada a fazer. Se mudou no script, recria.
    if jq -e --arg q "$query" --arg s "$stream" --argjson th "$threshold" --argjson w "$((window_min * 60000))" \
      --argjson g "$group_json" '.config.query == $q and .config.streams == [$s] and .config.search_within_ms == $w
        and .config.conditions.expression.right.value == $th and (.config.group_by // []) == $g' <<<"$existing" >/dev/null; then
      return 0
    fi
    api DELETE "/events/definitions/$(jq -r '.id' <<<"$existing")" >/dev/null
    log "alert outdated, recreating: ${title}"
  fi
  api POST "/events/definitions?schedule=true" "$(jq -nc --arg t "$title" --arg d "$description" \
    --argjson p "$priority" --arg s "$stream" --arg q "$query" --argjson th "$threshold" \
    --argjson w "$((window_min * 60000))" --argjson g "$group_json" '{ entity: {
      title: $t, description: $d, priority: $p, alert: true,
      config: {
        type: "aggregation-v1", query: $q, query_parameters: [], filters: [], streams: [$s],
        group_by: $g, series: [{id: "count-", type: "count"}],
        conditions: { expression: { expr: ">", left: { expr: "number-ref", ref: "count-" },
                                    right: { expr: "number", value: $th } } },
        search_within_ms: $w, execute_every_ms: 60000, use_cron_scheduling: false, event_limit: 100 },
      field_spec: {}, key_spec: [],
      notification_settings: { grace_period_ms: $w, backlog_size: 20 },
      notifications: [] } }')" >/dev/null
  log "alert created: ${title}"
}

# Uso: remove_event "Título" — apaga a definição de alerta com esse título, se existir (idempotente).
remove_event() {
  local title="$1" id
  for id in $(api GET "/events/definitions?per_page=200" | jq -r --arg t "$title" '.event_definitions[] | select(.title == $t) | .id'); do
    api DELETE "/events/definitions/${id}" >/dev/null
    log "legacy alert removed: ${title}"
  done
}

# ================================================================= execução
# Carregado com "source" (o smoke test usa as funções acima), só define as funções: não provisiona.
[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0
wait_for_graylog

ensure_input "GELF TCP (aplicações)" "org.graylog2.inputs.gelf.tcp.GELFTCPInput"
ensure_input "GELF UDP (Docker logging driver)" "org.graylog2.inputs.gelf.udp.GELFUDPInput"
# HTTP responde 202 ao gravar: para quem precisa saber se o log chegou (ex.: auditoria do Keycloak com fallback).
ensure_input "GELF HTTP (aplicações com confirmação)" "org.graylog2.inputs.gelf.http.GELFHttpInput" 12202
ensure_otel_input "OpenTelemetry gRPC (Claude Code)"

legado_index="$(ensure_index_set "Legado" "legado" "Logs do sistema legado (retenção limitada por LGPD).")"
sonarqube_index="$(ensure_index_set "SonarQube" "sonarqube" "Logs do SonarQube e do seu PostgreSQL (retenção limitada).")"
keycloak_index="$(ensure_index_set "Keycloak" "keycloak" "Auditoria e logs do Keycloak (retenção limitada por LGPD).")"
cadastro_index="$(ensure_index_set "Cadastro" "cadastro" "Logs do Cadastro (retenção limitada por LGPD).")"
grafana_index="$(ensure_index_set "Grafana" "grafana" "Logs do Grafana (retenção limitada por LGPD).")"
# RabbitMQ (ADR-0004): logs de infraestrutura sem dados pessoais; mesma retenção dos demais (LOG_RETENTION_DAYS).
rabbitmq_index="$(ensure_index_set "RabbitMQ" "rabbitmq" "Logs do broker RabbitMQ (infraestrutura, retenção limitada).")"
# Claude Code (spec 002 do ../workspace-grafana): eventos de uso já sem conteúdo nem dados pessoais (lista de
# permitidos no OpenTelemetry Collector); mesma retenção dos demais (LOG_RETENTION_DAYS).
claudecode_index="$(ensure_index_set "ClaudeCode" "claudecode" "Eventos de uso do Claude Code (sem conteúdo, retenção limitada).")"
# Campos somados pelo dashboard semanal do workspace-grafana (tokens, custo e duração).
ensure_field_types "$claudecode_index" otel_attributes_cost_usd=double otel_attributes_cost_usd_micros=long \
  otel_attributes_input_tokens=long otel_attributes_output_tokens=long otel_attributes_cache_read_tokens=long \
  otel_attributes_cache_creation_tokens=long otel_attributes_duration_ms=long

for rule in "$RULES_DIR"/*.rule; do ensure_rule "$(cat "$rule")"; done

# LGPD (ADR-0002): uma regra de mascaramento por campo, gerada dos modelos em rules/templates/.
# A máscara é aplicada antes de indexar: o que for gravado em claro fica pesquisável até a retenção apagar.
# Custo: cada nome de campo é uma regra a mais, e cada regra por tipo regrava todos os campos de texto.
# 1) Campos estruturados (estágio 3): o NOME do campo diz o tipo do dado. O campo é mascarado e o mesmo valor é
#    trocado pela máscara dentro dos textos, sem adivinhar. É assim que os sistemas devem enviar dados pessoais
#    (ex.: Serilog "CPF {Cpf}"). Nomes aceitos por tipo:
LGPD_CPF_FIELDS=(cpf Cpf CPF)
LGPD_CNPJ_FIELDS=(cnpj Cnpj CNPJ)
LGPD_PHONE_FIELDS=(phone Phone mobilePhone MobilePhone mobile_phone celular Celular telefone Telefone)
LGPD_LOGIN_FIELDS=(username user_name UserName Username login Login preferred_username email Email masked_login)
# 2) Textos (estágio 4, rede de segurança): o que vazou sem campo é reconhecido pelo formato. Inclui os campos que o
#    sink Serilog envia além do "message" (full_message, os da exceção e o RequestPath da requisição), os dos logs do
#    navegador (ClientMessage, ClientStack e a URL ClientSource), o motivo da pesquisa em logs (case_reference) e o
#    único campo de URL do access log do nginx (http_path; o log_format json_access não grava query string nem referer).
#    Também os campos de caminho/URL que o Serilog do .NET grava (Path, Location): um e-mail na URL (ex.: /users/<e-mail>)
#    não pode chegar em claro só porque o nome do campo não estava na lista. Campo de path/URL novo entra aqui.
LGPD_TEXT_FIELDS=(message full_message ExceptionMessage StackTrace RequestPath ClientMessage ClientStack ClientSource
  case_reference http_path Path Location)

lgpd_rule_titles=() lgpd_typed_titles=() lgpd_text_titles=()
lgpd_generate() { # <modelo> <campos...>: cria as regras e devolve os títulos (um por linha)
  local template="$1" field rule_source; shift
  for field in "$@"; do
    rule_source="$(render_rule "${RULES_DIR}/templates/${template}" "$field")"
    ensure_rule "$rule_source"
    rule_title "$rule_source"
  done
}
mapfile -t lgpd_typed_titles < <(
  lgpd_generate lgpd-cpf.rule.tmpl "${LGPD_CPF_FIELDS[@]}"
  lgpd_generate lgpd-cnpj.rule.tmpl "${LGPD_CNPJ_FIELDS[@]}"
  lgpd_generate lgpd-phone.rule.tmpl "${LGPD_PHONE_FIELDS[@]}"
  lgpd_generate lgpd-login.rule.tmpl "${LGPD_LOGIN_FIELDS[@]}")
mapfile -t lgpd_text_titles < <(lgpd_generate lgpd-text.rule.tmpl "${LGPD_TEXT_FIELDS[@]}")
lgpd_rule_titles=("${lgpd_typed_titles[@]}" "${lgpd_text_titles[@]}")
# Um processo substituído falharia em silêncio (set -e não pega o "< <(...)"): confere que todas foram criadas.
expected_rules=$(( ${#LGPD_CPF_FIELDS[@]} + ${#LGPD_CNPJ_FIELDS[@]} + ${#LGPD_PHONE_FIELDS[@]} + ${#LGPD_LOGIN_FIELDS[@]} + ${#LGPD_TEXT_FIELDS[@]} ))
[[ ${#lgpd_rule_titles[@]} -eq $expected_rules ]] || { echo "LGPD rules: expected ${expected_rules}, got ${#lgpd_rule_titles[@]}" >&2; exit 1; }
LGPD_TYPED_RULES="$(printf 'rule "%s"\n' "${lgpd_typed_titles[@]}")"
LGPD_TEXT_RULES="$(printf 'rule "%s"\n' "${lgpd_text_titles[@]}")"

pipeline_id="$(ensure_pipeline "Legado - enriquecimento" "$(cat <<EOF
pipeline "Legado - enriquecimento"
stage 0 match pass
rule "docker: service_name a partir da tag"
rule "docker: nível real pelo conteúdo"
rule "infra: nível real pelo texto (SonarQube e PostgreSQL)"
rule "keycloak: campos do log JSON do servidor"
rule "grafana: campos do log JSON"
stage 1 match pass
rule "nginx: campos do access log JSON"
rule "grafana: descartar texto de JSON malformado (LGPD)"
rule "keycloak: descartar eventos do listener padrão (LGPD)"
stage 2 match pass
rule "nginx: 5xx é erro"
rule "nginx: 4xx é aviso"
stage 3 match pass
rule "nível: nome legível"
${LGPD_TYPED_RULES}
stage 4 match pass
${LGPD_TEXT_RULES}
end
EOF
)")"
# Regras LGPD antigas (ex.: "LGPD: mascarar e-mail e CPF", só do "message") ou de campos retirados da lista.
remove_stale_rules "LGPD: mascarar" "${lgpd_rule_titles[@]}"
# Regra renomeada (agora também cobre o PostgreSQL do Keycloak): a antiga sai depois de o pipeline deixar de usá-la.
remove_stale_rules "sonarqube: nível real"
# "match pass": cada estágio segue para o próximo mesmo sem regra aplicável (senão o mascaramento LGPD seria pulado).
# Conectado ao stream padrão e executado antes do roteamento: os campos criados aqui já servem às regras dos streams.
api POST /system/pipelines/connections/to_pipeline "$(jq -nc --arg p "$pipeline_id" --arg s "$DEFAULT_STREAM_ID" \
  '{pipeline_id: $p, stream_ids: [$s]}')" >/dev/null
ensure_pipeline_before_streams

api_stream="$(ensure_stream "Legado - API" "Logs estruturados da Legado.Api (Serilog/GELF TCP)." "$legado_index" true \
  "[$(stream_rule service_name 1 legado-api)]")"
web_stream="$(ensure_stream "Legado - Web (nginx)" "Access log JSON do nginx do frontend." "$legado_index" true \
  "[$(stream_rule service_name 1 legado-web)]")"
infra_stream="$(ensure_stream "Legado - Infra" "SQL Server e migrator." "$legado_index" true \
  "[$(stream_rule service_name 2 '^legado-(sqlserver|migrator)$')]")"
errors_stream="$(ensure_stream "Legado - Erros" "Erros e falhas críticas de qualquer serviço do legado." "$legado_index" false \
  "[$(stream_rule service_name 2 '^legado-'),$(stream_rule level 4 4)]")"
browser_stream="$(ensure_stream "Legado - Navegador" "Eventos do frontend (erros JS, falhas e operações), enviados via API." "$legado_index" false \
  "[$(stream_rule service_name 1 legado-api),$(stream_rule log_source 1 browser)]")"
# Eventos do navegador chegam por endpoint anônimo e podem ser forjados: nunca entram na trilha de segurança.
security_stream="$(ensure_stream "Legado - Segurança" "Auditoria: login, logout, tokens recusados, rate limit, assinatura interna recusada (OWASP A09)." "$legado_index" false \
  "[$(stream_rule service_name 1 legado-api),$(stream_rule message 2 '(Sign-in|signed (in|out)|Access token rejected|Rate limit exceeded|registered|Internal API signature rejected)'),$(stream_rule log_source 1 browser true)]")"

# SonarQube (projeto ../sonarqube): servidor e PostgreSQL pelo Docker GELF driver.
sonarqube_stream="$(ensure_stream "SonarQube - Infra" "Servidor SonarQube e seu PostgreSQL." "$sonarqube_index" true \
  "[$(stream_rule service_name 2 '^sonarqube(-db)?$')]")"
# Grafana (projeto ../grafana): logs JSON do stdout pelo Docker GELF driver (tag "grafana").
grafana_stream="$(ensure_stream "Grafana - Infra" "Logs do servidor Grafana (login e e-mail de operador não são indexados)." "$grafana_index" true \
  "[$(stream_rule service_name 1 grafana)]")"
# RabbitMQ (projeto ../rabbitmq, ADR-0004): o Fluent Bit lê o log JSON do broker e envia por GELF TCP só time, level
# (numérico syslog, convertido na origem), o texto e service_name/tag "rabbitmq". Não precisa de regra de pipeline própria.
rabbitmq_stream="$(ensure_stream "RabbitMQ - Infra" "Logs do broker RabbitMQ (usuários técnicos, sem dados pessoais)." "$rabbitmq_index" true \
  "[$(stream_rule service_name 1 rabbitmq)]")"
# Claude Code: o input OpenTelemetry grava o atributo de recurso service.name como otel_resource_attributes_service_name
# ("claude-code" no terminal e nas IDEs, "claude-code-desktop" na aba Code do Claude Desktop).
claudecode_stream="$(ensure_stream "Claude Code - Telemetria" "Eventos de uso do Claude Code: tokens, custo, ferramentas e erros (sem prompts nem comandos)." "$claudecode_index" true \
  "[$(stream_rule otel_resource_attributes_service_name 2 '^claude-code(-desktop)?$')]")"
# Keycloak (projeto ../keycloak): auditoria via GELF HTTP (listener workspace-audit, sem dados pessoais) e
# servidor/PostgreSQL pelo Docker GELF driver.
keycloak_audit_stream="$(ensure_stream "Keycloak - Auditoria" "Logins, falhas e ações administrativas (id técnico do usuário, sem dados pessoais)." "$keycloak_index" true \
  "[$(stream_rule service_name 1 keycloak)]")"
keycloak_server_stream="$(ensure_stream "Keycloak - Servidor" "Logs do servidor Keycloak e do seu PostgreSQL." "$keycloak_index" true \
  "[$(stream_rule service_name 2 '^keycloak-(server|db)$')]")"
# Migração sob demanda do Legado (spec 001 do cadastro): eventos LEGACY_* e RESET_UNKNOWN_USER da auditoria do
# Keycloak, com o identificador mascarado (ADR-0007 do keycloak). Também ficam em "Keycloak - Auditoria".
migration_stream="$(ensure_stream "Identidade - Migração" "Migração do Legado para o Keycloak e tentativas inválidas (login mascarado)." "$keycloak_index" false \
  "[$(stream_rule service_name 1 keycloak),$(stream_rule type 2 '^(LEGACY_.+|RESET_UNKNOWN_USER)$')]")"

# Cadastro (projeto ../cadastro), mesmo padrão do legado: a Cadastro.Api envia por Serilog/GELF TCP com
# service_name=cadastro-api; o nginx do frontend, pelo Docker GELF driver com tag cadastro-web (access log JSON).
cadastro_api_stream="$(ensure_stream "Cadastro - API" "Logs estruturados da Cadastro.Api (BFF, Serilog/GELF TCP)." "$cadastro_index" true \
  "[$(stream_rule service_name 1 cadastro-api)]")"
cadastro_web_stream="$(ensure_stream "Cadastro - Web (nginx)" "Access log JSON do nginx do frontend do Cadastro." "$cadastro_index" true \
  "[$(stream_rule service_name 1 cadastro-web)]")"
cadastro_errors_stream="$(ensure_stream "Cadastro - Erros" "Erros e falhas críticas de qualquer serviço do Cadastro." "$cadastro_index" false \
  "[$(stream_rule service_name 2 '^cadastro-'),$(stream_rule level 4 4)]")"
cadastro_browser_stream="$(ensure_stream "Cadastro - Navegador" "Eventos do frontend do Cadastro, enviados via API." "$cadastro_index" false \
  "[$(stream_rule service_name 1 cadastro-api),$(stream_rule log_source 1 browser)]")"
# Eventos do navegador chegam por endpoint anônimo e podem ser forjados: nunca entram na trilha de segurança.
cadastro_security_stream="$(ensure_stream "Cadastro - Segurança" "Login, logout, acesso negado, rate limit e cadastro (OWASP A09)." "$cadastro_index" false \
  "[$(stream_rule service_name 1 cadastro-api),$(stream_rule message 2 '(Sign-in|signed (in|out)|Access denied|User import access denied|Rate limit exceeded|registered)'),$(stream_rule log_source 1 browser true)]")"
# Pesquisa em logs por token (ADR-0003, item 7): cada consulta gerada (log_search_query_issued) e cada tentativa sem a
# role (log_search_access_denied, 403), com investigator_id, data_type, case_reference e tokens, nunca o valor. Fica no
# índice do Cadastro (retenção LOG_RETENTION_DAYS: 30 dias mínimos, apagado até 35) e também em "Cadastro - API".
cadastro_log_search_stream="$(ensure_stream "Cadastro - Pesquisa em logs (LGPD)" "Trilha de auditoria das pesquisas em logs por token: investigador, tipo de dado, motivo e tokens (sem o valor pesquisado)." "$cadastro_index" false \
  "[$(stream_rule service_name 1 cadastro-api),$(stream_rule audit_event 2 '^log_search_(query_issued|access_denied)$'),$(stream_rule log_source 1 browser true)]")"

# Títulos antigos ("Sistema: assunto") de antes do padrão "<Sistema> - <Assunto>": remove para não duplicar alertas.
LEGACY_EVENT_TITLES=(
  "Legado: erros na aplicação"
  "Legado: erros no navegador"
  "Legado: falhas de autenticação em massa"
  "Legado: rate limit acionado"
  "Legado: API lenta"
  "Legado: erros 5xx no nginx"
  "SonarQube: erros no servidor"
  "Keycloak: falhas de login em massa"
  "Keycloak: auditoria salva no fallback"
  "Keycloak: erros no servidor"
)
for legacy_title in "${LEGACY_EVENT_TITLES[@]}"; do remove_event "$legacy_title"; done

# Todos os alertas ignoram as mensagens sintéticas do smoke test (campo smoke_test="true"; o GELF descarta
# campos booleanos, por isso o valor é texto), para não gerar alarme falso.
REAL="NOT smoke_test:true"
# Alertas de backend ignoram eventos do navegador (forjáveis); esses têm alerta próprio e de menor prioridade.
ensure_event "Legado - Erros na aplicação" "Qualquer Error/Critical em serviços do legado nos últimos 5 minutos." 3 \
  "$errors_stream" "${REAL} AND NOT log_source:browser" 0 5
ensure_event "Legado - Erros no navegador" "Erros JavaScript ou falhas inesperadas reportadas pelo frontend." 2 \
  "$browser_stream" "${REAL} AND level:<=3" 0 5
ensure_event "Legado - Falhas de autenticação em massa" "Mais de 20 logins falhos ou tokens recusados em 5 minutos (força bruta / roubo de token)." 3 \
  "$security_stream" "${REAL} AND (message:\"Sign-in failed\" OR message:\"Sign-in rejected\" OR message:\"Access token rejected\") AND NOT log_source:browser" 20 5
ensure_event "Legado - Rate limit acionado" "Algum cliente excedeu o limite de requisições." 2 \
  "$security_stream" "${REAL} AND message:\"Rate limit exceeded\" AND NOT log_source:browser" 0 5
# API interna de migração (ADR-0005 do legado): só Keycloak e Cadastro assinam; qualquer recusa é ataque ou chave/relógio errado.
ensure_event "Legado - Assinatura interna recusada" "Chamada à API interna de migração com assinatura recusada (chave desconhecida, expirada, inválida ou reenviada)." 3 \
  "$security_stream" "${REAL} AND message:\"Internal API signature rejected\" AND NOT log_source:browser" 0 5
ensure_event "Legado - API lenta" "Mais de 10 requisições acima de 1 s em 5 minutos." 2 \
  "$api_stream" "${REAL} AND Elapsed:>1000" 10 5
ensure_event "Legado - Erros 5xx no nginx" "Respostas 5xx servidas pelo frontend/proxy." 2 \
  "$web_stream" "${REAL} AND http_status:>=500" 0 5
ensure_event "SonarQube - Erros no servidor" "Qualquer Error/Critical no SonarQube ou no seu PostgreSQL nos últimos 5 minutos." 2 \
  "$sonarqube_stream" "${REAL} AND level:<=3" 0 5
ensure_event "Keycloak - Falhas de login em massa" "Mais de 20 logins falhos em 5 minutos (força bruta / credential stuffing)." 3 \
  "$keycloak_audit_stream" "${REAL} AND type:LOGIN_ERROR" 20 5
ensure_event "Keycloak - Auditoria salva no fallback" "O Graylog ficou indisponível e registros de auditoria foram salvos no arquivo local do Keycloak." 3 \
  "$keycloak_audit_stream" "${REAL} AND type:AUDIT_FALLBACK_USED" 0 5
ensure_event "Keycloak - Erros no servidor" "Qualquer Error/Critical no Keycloak ou no seu PostgreSQL nos últimos 5 minutos." 2 \
  "$keycloak_server_stream" "${REAL} AND level:<=3" 0 5
# RabbitMQ (ADR-0004): login recusado tem alerta próprio. Formato real (RabbitMQ 4.3, conferido por
# ../rabbitmq/scripts/e2e-graylog.sh): cada recusa gera 2 linhas com "invalid credentials": no management, 2 warnings
# ("User '<u>' failed to authenticate: ..." e "HTTP access denied: ..."); no AMQP, 1 warning ("... failed to
# authenticate ...") e 1 error ("Error on AMQP connection ...: PLAIN login refused: ..."). Por isso os erros excluem
# "invalid credentials" e o alerta de login conta só "failed to authenticate" (1 linha por tentativa, nos dois protocolos).
# Os demais erros isolados (cliente que derruba a conexão, handshake expirado) são ruído; 5 ou mais em 5 minutos indicam
# problema persistente.
ensure_event "RabbitMQ - Erros no broker" "5 ou mais Error/Critical no broker em 5 minutos (fora logins recusados)." 2 \
  "$rabbitmq_stream" "${REAL} AND level:<=3 AND NOT message:\"invalid credentials\"" 4 5
ensure_event "RabbitMQ - Falhas de login em massa" "Mais de 20 logins recusados (AMQP ou management) em 5 minutos (força bruta, credencial vazada ou expirada)." 3 \
  "$rabbitmq_stream" "${REAL} AND message:\"failed to authenticate\"" 20 5

ensure_event "Identidade - Tentativas de migração inválidas" "Mais de 30 logins/resets inválidos de usuários fora do Keycloak em 5 minutos (enumeração / credential stuffing)." 3 \
  "$migration_stream" "${REAL} AND (type:LEGACY_USER_NOT_FOUND OR type:LEGACY_PASSWORD_MISMATCH OR type:LEGACY_ACCOUNT_LOCKED OR type:RESET_UNKNOWN_USER)" 30 5
ensure_event "Identidade - Legado indisponível" "5 ou mais falhas ao consultar o Legado em 5 minutos: quem ainda não migrou não consegue entrar." 3 \
  "$migration_stream" "${REAL} AND type:LEGACY_UNAVAILABLE" 4 5
ensure_event "Identidade - Falha ao marcar migração" "O Legado não registrou uma migração concluída: a conta continua ativa no Legado (reprocessar o PUT)." 2 \
  "$migration_stream" "${REAL} AND type:LEGACY_MIGRATION_MARK_FAILED" 0 5
ensure_event "Cadastro - Erros na aplicação" "Qualquer Error/Critical em serviços do Cadastro nos últimos 5 minutos." 3 \
  "$cadastro_errors_stream" "${REAL} AND NOT log_source:browser" 0 5
ensure_event "Cadastro - Erros no navegador" "Erros JavaScript ou falhas inesperadas reportadas pelo frontend do Cadastro." 2 \
  "$cadastro_browser_stream" "${REAL} AND level:<=3" 0 5
ensure_event "Cadastro - Erros 5xx no nginx" "Respostas 5xx servidas pelo frontend/proxy do Cadastro." 2 \
  "$cadastro_web_stream" "${REAL} AND http_status:>=500" 0 5
# O endpoint é um oráculo ("este CPF aparece nos logs?"): volume anormal de um investigador sugere abuso ou conta tomada.
ensure_event "Cadastro - Excesso de pesquisas em logs" "Mais de 10 pesquisas em logs do mesmo investigador em 10 minutos." 3 \
  "$cadastro_log_search_stream" "${REAL} AND audit_event:log_search_query_issued" 10 10 investigator_id
# Tentativas sem a role (403) repetidas pelo mesmo investigador_id: sondagem do oráculo ou conta sem permissão insistindo.
ensure_event "Cadastro - Acessos negados à pesquisa em logs" "Mais de 2 tentativas negadas (403) de pesquisa em logs do mesmo usuário em 10 minutos." 3 \
  "$cadastro_log_search_stream" "${REAL} AND audit_event:log_search_access_denied" 2 10 investigator_id

log "done (streams: cadastro-api=${cadastro_api_stream} cadastro-security=${cadastro_security_stream} cadastro-log-search=${cadastro_log_search_stream} migration=${migration_stream} api=${api_stream} web=${web_stream} infra=${infra_stream} errors=${errors_stream} browser=${browser_stream} security=${security_stream} sonarqube=${sonarqube_stream} grafana=${grafana_stream} rabbitmq=${rabbitmq_stream} claudecode=${claudecode_stream} keycloak-audit=${keycloak_audit_stream} keycloak-server=${keycloak_server_stream})"

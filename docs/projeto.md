# Warden — monitor de vulnerabilidades em dependências

Documento de concepção. Reúne as decisões discutidas até aqui: produto, fontes de dados, modelo de acesso, telas, arquitetura, banco de dados, hospedagem e uma funcionalidade futura de detecção de segredos.

---

## 1. O que é o produto

Uma aplicação web que mantém o inventário de dependências dos nossos projetos e avisa quando alguma delas tem uma vulnerabilidade conhecida publicada.

A pergunta que o painel responde é: **quais dos nossos projetos usam uma versão afetada, qual merece atenção primeiro e qual atualização resolve?**

### Diferencial

"Escanear e alertar" não diferencia: Dependabot (gratuito), Renovate, Snyk, Trivy e OWASP Dependency-Track já fazem isso. O Dependency-Track, em particular, é open source e já recebe SBOM (CycloneDX), consulta OSV/NVD, enriquece com KEV e EPSS, tem fluxo de análise (VEX), webhooks e hierarquia de projetos — tudo sem acesso ao código.

O espaço que sobra está na camada acima:

- **Visão consolidada multi-cliente e multi-provedor**: a dor de uma software house com dezenas de repositórios de clientes diferentes, em GitHub e GitLab, com multi-tenancy real e UX enxuta.
- **Priorização real**: exploração ativa (KEV), probabilidade de exploração (EPSS), contexto (produção vs. dev, direta vs. transitiva) e severidade, em vez de uma lista de centenas de alertas.
- **Fluxo de correção com SLA**: fila priorizada, responsável, prazo de correção, alerta em Slack/Discord, registro de risco aceito com expiração e trilha de auditoria.
- **Relatórios por cliente e de conformidade** (PCI DSS, BACEN) para clientes regulados.

### Decisão de construção e referência

A decisão é **construir o motor próprio** (visando controle total sobre multi-tenancy, UX enxuta para software house e relatórios de conformidade). Como referência prática antes ou durante o piloto, vale rodar o OWASP Dependency-Track internamente por algumas semanas em projetos nossos para mapear lacunas concretas de UX, priorização e relatórios que o Warden deve resolver melhor.

---

## 2. Fontes de vulnerabilidades

Consultas por API REST. MCP não é necessário para o job agendado; só faria sentido depois, se quisermos que um assistente consulte o painel.

| Fonte | Papel | Acesso |
|---|---|---|
| **OSV.dev** | Base principal. Agrega GitHub Advisory Database e os bancos dos ecossistemas (NuGet, npm, PyPI, Go, Maven etc.). Consulta por `purl` ou ecossistema + pacote + versão. | `POST /v1/querybatch`, `GET /v1/vulns/{id}`, e base offline (`osv-scanner --offline` / dumps GCS por ecossistema) |
| **CISA KEV** | Priorização: vulnerabilidades com exploração confirmada no mundo real (indexado por CVE). | Feed JSON público |
| **EPSS (FIRST.org)** | Priorização: probabilidade de exploração nos próximos 30 dias, para praticamente toda CVE (indexado por CVE). | `api.first.org/data/v1/epss` |
| **NVD API 2.0** | Opcional, só para enriquecer CVSS quando ausente. Não serve como base: identifica produtos por CPE, o que gera falso positivo no casamento com pacotes. | API REST com chave |

Regras:

- **Aceitar avisos sem CVE** (GHSA, PYSEC, RUSTSEC e outros identificadores).
- **Deduplicar por `aliases` (ID canônico)**: o OSV frequentemente retorna múltiplos avisos para a mesma falha (ex.: `GHSA-*` e `PYSEC-*` apontando para o mesmo `CVE-*`). O sistema agrupa sob um identificador canônico (priorizando `CVE-*` quando existir) para evitar achados e alertas duplicados.
- **Ponte OSV -> KEV/EPSS**: como KEV e EPSS são indexados por CVE, o enriquecimento extrai os `CVE-*` de `aliases` de cada aviso do OSV.
- **Calcular score CVSS na ingestão**: o OSV frequentemente traz o vetor CVSS (v3.1/v4.0) sem o score numérico pronto; o backend calcula o score e a severidade padronizada a partir do vetor.
- **Usar a data de modificação (`modified`) do aviso**, não só a de publicação: faixas de versões afetadas são corrigidas depois.
- **Tratar avisos retirados (`withdrawn`)**: fechar os achados associados com status próprio (`withdrawn`), sem confundi-los com correções feitas pelo time.
- **Atribuição e licença**: guardar a origem, o link e a licença de cada aviso, para atribuição e revisão de termos de redistribuição em uso comercial.
- **Pacotes internos/privados**: decisão para o piloto/MVP é usar a **API pública do OSV com filtro de escopos/prefixos privados ignorados** (ex.: `@cliente-banco/*`, `Empresa.*`) antes de chamar a API externa, evitando enviar nomes de módulos internos para fora. Na Fase 4, entra o cruzamento offline (`osv-scanner --offline`) para privacidade total sem listas manuais.

As fontes **não** são configuráveis pelo usuário. Cada uma tem formato e lógica próprios, então adicionar uma fonte é trabalho de código. O painel mostra apenas uma página de leitura com as fontes e a última sincronização.

---

## 3. Modelo de monitoramento

Dois processos separados, em vez de "buscar CVEs novas e então escanear os repositórios":

1. **Inventário de dependências** por projeto, atualizado quando as dependências mudam.
2. **Avaliação de vulnerabilidades** na frequência configurada (6, 12 ou 24 horas), cruzada com o inventário já salvo.

O repositório só é lido quando o inventário muda. O job agendado não baixa nada dos repositórios.

Momentos de verificação:

- **Na entrada do projeto**: verificar todo o inventário, para que vulnerabilidades antigas ainda presentes apareçam (gerando um único resumo de onboarding, sem inundar o canal de alertas).
- **A cada novo inventário**: verificar o que entrou e o que saiu.
- **A cada ciclo agendado**: reavaliar os pacotes ativos dos inventários salvos contra avisos novos, alterados e retirados, e verificar prazos de expiração de riscos aceitos.

Regras do ciclo de vida de um achado (`finding`):

- Um item só é marcado como **`resolved`** quando um novo inventário confirma que a dependência foi atualizada para versão segura ou removida.
- Se um aviso for retirado pela fonte, o item passa para **`withdrawn`** (não `resolved`).
- Decisões de triagem (**`accepted`** ou **`not_applicable`**) permanecem válidas entre atualizações menores do mesmo pacote enquanto a mesma vulnerabilidade continuar presente (ex.: atualizar `pkg@1.2.0` para `1.2.1` mantendo a mesma CVE não descarta a aceitação nem dispara novo alerta).
- **`accepted`** tem data de expiração (`expires_at`), alinhada à política de compliance (PCI DSS / BACEN); 7 dias antes de vencer gera aviso prévio e, ao expirar, o item volta para `open` e notifica o canal.
- Toda mudança de estado (inclusive reabertura por rollback) fica registrada em trilha de auditoria (`finding_event`).

### Política padrão de SLA e expiração de risco aceito

Valores padrão da plataforma (configuráveis por organização, sobrescritíveis por grupo/cliente e revisáveis conforme operação real):

| Classificação (produção) | SLA de correção (a partir de `first_seen_at`) | Prazo máximo de risco aceito (`accepted_expires_at`) |
|---|---|---|
| **No CISA KEV (exploração ativa)** | **7 dias** | **30 dias** |
| **Crítica** | **15 dias** | **30 dias** |
| **Alta** | **30 dias** | **90 dias** |
| **Média** | **90 dias** | **180 dias** |
| **Baixa / `devDependencies`** | **Sem SLA obrigatório** | **180 dias** |

Cada projeto mostra **duas datas**: último inventário recebido e última consulta às fontes. Sem isso, o painel pode parecer em dia enquanto avalia um build de três meses atrás. Para projetos em modo push, há também detecção de **inventário obsoleto** (*stale inventory*): alerta opcional caso um projeto passe mais de X dias sem enviar novo SBOM (ex.: workflow quebrado ou desativado no CI).

---

## 4. Acesso aos repositórios

Não é preciso ler o código todo. Bastam os arquivos que registram as versões resolvidas (`packages.lock.json`, `package-lock.json`, `pnpm-lock.yaml`, `go.sum`, `composer.lock` etc.) ou um SBOM.

| Modo | Como funciona | O que o produto consegue acessar |
|---|---|---|
| **Push (inventário enviado pelo CI)** | Um passo no GitHub Actions ou GitLab CI gera um SBOM (CycloneDX) e envia para a nossa API, com token do projeto e o commit. | Só o inventário. Não existe credencial de leitura do repositório. |
| **Pull — GitHub** | GitHub App instalada apenas nos repositórios escolhidos, com leitura de conteúdo. Tokens de curta duração, sem vínculo com usuário, com webhooks. | O repositório inteiro. Ler só os lockfiles é regra da aplicação. |
| **Pull — GitLab** | Project access token com `read_repository`. | O repositório inteiro, idem. |

Nem GitHub nem GitLab têm permissão por arquivo. No modo pull, o cliente precisa confiar que só lemos os arquivos de dependências — e a tela de configuração deve deixar isso explícito.

**Começar pelo push.** Motivos:

- Atende GitHub e GitLab com a mesma implementação no servidor.
- Elimina o armazenamento de credenciais de repositório dos clientes.
- É o argumento mais forte para empresas restritivas.
- É mais preciso: o SBOM gerado no build inclui dependências transitivas e o grafo de dependências (quem puxou cada transitiva). Em .NET, sem `packages.lock.json`, o `.csproj` só lista as diretas.

O painel deve afirmar apenas o que a evidência sustenta: "versão afetada presente no build X". Saber se a função vulnerável é de fato executada é outra análise.

**Não escrever o motor.** Usar OSV-Scanner, Trivy ou Syft para gerar o inventário e apoiar o cruzamento. O valor está na camada de produto.

### Níveis de acesso

O que define o nível de acesso é **onde o scan roda**, não o que ele analisa. Um scan mais amplo não exige necessariamente mais permissão.

| Nível | O que o Warden recebe | O que dá para analisar |
|---|---|---|
| **1. Inventário via CI** | Só a lista de componentes (SBOM) | Vulnerabilidades em dependências |
| **2. Achados via CI** | Só os resultados de scanners que rodam no CI do cliente | Segredos vazados e, no futuro, análise estática |
| **3. Leitura de lockfiles (acesso direto)** | Credencial de leitura; lemos só os arquivos de dependências | Vulnerabilidades em dependências, sem configurar CI |
| **4. Leitura completa (acesso direto)** | Credencial de leitura; clonamos o repositório e o histórico | Tudo, sem configurar CI |

- Os níveis 1 e 2 cobrem todas as análises sem acesso ao código. O custo é um passo no CI para cada tipo de scan.
- Os níveis 3 e 4 trocam confiança por conveniência: o cliente não mexe no CI, mas entrega uma credencial.
- A permissão dos níveis 3 e 4 é a mesma no provedor. A diferença entre "só lockfiles" e "tudo" é regra do Warden, e a tela precisa dizer isso.

Na evolução do produto, isso vira **duas escolhas independentes por projeto** (o que analisar e como coletar, por tipo de análise — ex.: dependências por acesso direto e segredos via CI).

Ordem sugerida: nível 1 no piloto, depois o 3 (modo pull), depois o 2 quando os segredos entrarem. O nível 4 só se algum cliente pedir: ele faz o código dos clientes passar pela nossa infraestrutura (se entrar, o clone é efêmero: analisar e descartar, sem armazenar código).

> Nota de modelagem: a tabela de configuração por tipo de análise (`project_scan`) só entra no banco na Fase 6, quando segredos forem implementados, para manter o schema do MVP de dependências simples.

### Configuração no CI do cliente

É um arquivo YAML de pipeline no repositório do cliente.

- **GitHub Actions**: um workflow próprio, `.github/workflows/warden.yml`. O nome `warden.yml` é preferível a `security.yml`, que tende a colidir com workflows já existentes.
- **GitLab CI**: o pipeline é um arquivo só (`.gitlab-ci.yml`), então é um job a mais nele, ou um `include` apontando para um template nosso.

O arquivo faz duas coisas: gera o SBOM e envia para a API com o token do projeto, guardado como secret do CI (`WARDEN_TOKEN`).

```yaml
# .github/workflows/warden.yml
name: Warden
on:
  push:
    branches: [main]

jobs:
  inventario:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # Em projetos .NET sem packages.lock.json, rodar `dotnet restore` antes
      # para gerar project.assets.json e capturar dependências transitivas.

      - name: Gerar SBOM
        uses: aquasecurity/trivy-action@master   # em produção, fixar por SHA
        with:
          scan-type: fs
          format: cyclonedx
          output: sbom.json

      - name: Enviar inventário
        run: |
          curl -fsS -X POST https://warden.exemplo.dev/api/v1/ingest \
            -H "Authorization: Bearer ${{ secrets.WARDEN_TOKEN }}" \
            -H "X-Commit: ${{ github.sha }}" \
            --data-binary @sbom.json
```

Pontos de desenho:

- **`curl -fsS`**: garante que erros HTTP (401, 422, 500) falhem o step no CI em vez de passarem silenciosamente como sucesso.
- **Disparo**: push no branch principal (mais `schedule` semanal opcional para projetos sem commits frequentes). Enviar a cada push é simples e o servidor descarta inventários idênticos por hash do conteúdo.
- **Um token por projeto**, com permissão só de envio, prefixo visível para identificação, suporte a rotação, expiração e revogação. Se vazar, o pior caso é alguém enviar um inventário falso daquele projeto.
- **Evolução de autenticação no CI**: suportar OIDC do GitHub Actions e GitLab CI para eliminar tokens estáticos de longa duração.
- **Evolução de distribuição**: publicar uma action própria (`uses: warden/scan@v1`) e um componente de GitLab CI, para o arquivo do cliente ter poucas linhas e podermos trocar o gerador de SBOM sem pedir mudança a ninguém.

---

## 5. Organização, clientes e permissões

```
Organização  (a empresa que usa a plataforma)
  └─ Grupo   (um cliente; projetos internos ficam no grupo "Interno")
       └─ Projeto  (um repositório monitorado)
```

- **Organização**: fronteira de isolamento total (reforçada no banco via `organization_id` e Row-Level Security). Guarda cobrança, canais de alerta, políticas padrão de SLA e integrações com provedores.
- **Grupo**: organiza e filtra por cliente, gera relatório por cliente e define padrões de alerta e SLA herdados.
- **Projeto**: guarda inventário, vulnerabilidades e configuração de coleta. A relação é **1 repositório = 1 projeto**; em monorepos, os subprojetos/apps são diferenciados por `manifest_path` nos componentes do inventário.

Papéis fixos, sem permissões granulares:

| Papel | Pode |
|---|---|
| **Admin** (só na organização) | Tudo: membros, canais de alerta, políticas de SLA, integrações |
| **Mantenedor** | Criar e configurar projetos, regras de alerta, aceitar risco, gerar relatórios |
| **Leitor** | Ver a fila, os projetos e relatórios, comentar |

O papel pode ser atribuído em qualquer nível e vale para tudo abaixo:

| Atribuição | Caso típico | Enxerga |
|---|---|---|
| Na organização | CTO, chefe do setor | Todos os clientes e projetos |
| No grupo | Tech lead da conta | Todos os projetos do cliente, inclusive os futuros |
| No projeto | Desenvolvedor | Só aquele projeto |

Com papéis em mais de um nível, vale o maior. Não há "negar" em nível inferior.

**Acesso exclusivamente interno nesta etapa**: clientes finais não terão acesso ao painel agora (recebem relatórios exportados). O modelo hierárquico já deixa o caminho preparado para, em uma decisão futura, liberar acesso de `Leitor` ao grupo do cliente (com separação entre notas internas e visíveis ao cliente).

---

## 6. Telas

### Uso diário

1. **Fila de correção** (tela inicial): vulnerabilidades abertas dos projetos que o usuário enxerga, ordenadas por uma política determinística de prioridade:
   1. `in_kev = true` (exploração ativa no topo)
   2. `EPSS >= 0.10` (ou percentil >= 90%) combinado com severidade Crítica/Alta em dependência de produção
   3. Severidade e EPSS decrescentes
   4. Dependências de desenvolvimento (`is_dev = true`) e itens sem correção disponível claramente sinalizados (e filtráveis) para não poluir a fila acionável.

   Filtros por cliente, severidade, produção/dev, correção disponível, SLA vencido, status e busca.
2. **Detalhe da vulnerabilidade**: pacote, versão encontrada, versão corrigida (quando existir), escopo (produção vs. dev), dependência direta ou transitiva com a **cadeia de origem** ("introduzida por X" e caminho do manifest em monorepos), aviso original, outros projetos afetados, prazo de SLA, vínculo opcional com ticket externo (Jira/Linear/GitHub/GitLab Issues) e histórico de auditoria. Permite marcar "risco aceito" (com justificativa obrigatória e data de expiração) ou "não se aplica" (com justificativa obrigatória).
3. **Projetos**: lista por cliente com contagem por severidade, status do SLA e as duas datas (com destaque para inventário obsoleto). O detalhe do projeto tem abas de vulnerabilidades, dependências, configuração e acesso.
4. **Relatórios**: visão executiva por cliente (abertas por severidade, cumprimento de SLA, tempo médio de correção, riscos aceitos ativos e próximos de expirar) com exportação em PDF e CSV para auditorias e conformidade (PCI DSS, BACEN).

### Configuração

5. **Configuração do projeto** (aba dentro do projeto): modo push ou pull, frequência, responsável, prefixos de pacotes privados a ignorar, alerta de inventário obsoleto. No push, gerenciamento de tokens de envio (criar/rotacionar/revogar) e o trecho pronto para o CI.
6. **Alertas**: canais cadastrados uma vez na organização; regras com padrão na organização e sobrescrita por grupo ou projeto.
7. **Membros**: convite, papel e remoção. Cada grupo e projeto tem também uma aba "Acesso".
8. **Fontes** (somente leitura): fontes usadas e última sincronização.

---

## 7. Alertas (Slack e Discord)

Ambos aceitam incoming webhook: um POST com JSON, sem OAuth nem bot.

- **Roteamento**: cada projeto aponta para um canal; há um canal padrão por organização (com sobrescrita por grupo/projeto).
- **Onboarding sem ruído**: na primeira ingestão de um projeto, envia-se um único resumo de baseline ("Projeto X conectado: N críticas, M altas...") em vez de disparar alertas individuais para o passivo histórico.
- **Imediato ou resumo**: alerta na hora para KEV, crítica em produção ou risco aceito expirado; resumo diário para o resto (incluindo aviso prévio **7 dias antes** de um risco aceito expirar).
- **Inventário obsoleto**: alerta opcional quando um projeto em modo push ultrapassa o limite de dias sem novo envio de SBOM.
- **Deduplicação com estado**: chave projeto + pacote + aviso canônico. O `notification_log` registra o estado notificado (severidade, `in_kev`, existência de correção) para só notificar de novo se algo relevante mudar (entrou no KEV, saiu correção, severidade subiu) e evitar repetir diariamente os mesmos itens já enviados no resumo.
- **Mensagem acionável**: pacote, versão atual, versão corrigida, se é direta/transitiva (e de produção/dev), link para o item no painel.
- **Severidade desconhecida** continua visível no painel.

A URL do webhook é um segredo e fica criptografada no banco.

---

## 8. Arquitetura

- **Monólito modular em TypeScript**. A carga é pequena: CRUD multi-tenant e jobs agendados. Sem microsserviços, Redis ou Kafka.
- **API REST** para o painel, mais o endpoint de ingestão de SBOM autenticado por token de projeto.
- **Worker** no mesmo código, em outro modo de execução: sincroniza fontes, cruza, coleta lockfiles (modo pull) e envia alertas. No piloto, roda no mesmo processo da API com agendador em memória.
- **Fila de jobs no próprio Postgres** (`pg-boss`, usando `FOR UPDATE SKIP LOCKED`).
- **Login por OIDC** (Google, Microsoft, GitHub), sem senha própria.
- **Frontend React + Vite + TypeScript** como SPA estática. Sem SSR: é um painel autenticado, sem SEO.

```
CI do cliente ──SBOM──▶ API ──▶ Postgres ◀── Worker ◀── OSV / KEV / EPSS
                         ▲                      │
                     Painel (SPA)               └──▶ Slack / Discord
```

### Stack definida (TypeScript full-stack)

| Camada | Escolha |
|---|---|
| Runtime | Node.js LTS |
| HTTP | Fastify, com validação em Zod |
| Banco | Drizzle ORM |
| Migrações | drizzle-kit |
| Fila | pg-boss (sobre Postgres) |
| Scanner | `osv-scanner` chamado como subprocesso (para cruzamento offline) |
| Repositório | Pastas independentes no mesmo repositório: `api` e `web` (sem monorepo/workspaces) |

**Motivos da escolha**

- Uma linguagem só ponta a ponta, facilitando a manutenção entre API e painel sem a complexidade de workspaces.
- Maior velocidade para entregar CRUD, autenticação, relatórios e telas com o time atual, e contratação mais fácil.
- Evita reescrever comparadores de versão por ecossistema em JS/TS: o cruzamento inicial usa a API do OSV, e quando o modo offline entrar, o worker invoca o binário oficial do `osv-scanner` (`--sbom --offline`) como subprocesso.
- Cuidados conhecidos: incluir o binário do `osv-scanner` na imagem do contêiner (quando offline entrar), tratar códigos de saída/erros do subprocesso e monitorar a própria árvore de dependências npm usando o próprio Warden.

---

## 9. Banco de dados

SQL, com **Postgres desde o piloto**. O domínio é relacional: o trabalho central é cruzar componentes e avisos, filtrado por permissões hierárquicas e isolamento multi-tenant.

### Por que Postgres desde o dia 1 (em vez de SQLite no piloto)

Subir Postgres localmente via Docker Compose leva segundos e evita trabalho descartável de reescrever schemas (`sqliteTable` -> `pgTable`), recriar migrações e abrir mão de `jsonb`, `timestamptz` e constraints adequadas no piloto.

Para manter o piloto enxuto:

- **Um processo só no piloto** (API e agendador em memória juntos, sem fila externa).
- Escopo reduzido: modo push apenas (envio de SBOM por `curl`), cruzamento pela API do OSV (com lista simples de prefixos privados ignorados), KEV e EPSS, fila de correção priorizada, um webhook de Slack ou Discord, sem multi-tenant nem login na primeira semana.
- Na versão para o time, o mesmo banco já suporta fila de jobs (`pg-boss` com `FOR UPDATE SKIP LOCKED`), worker separado e **Row-Level Security (RLS)** por `organization_id`.

### Tabelas

```
-- Tenancy e acesso
organization        (id, name, default_sla_days_json)
user                (id, email, name)
client_group        (id, organization_id, name, sla_days_override_json?)
project             (id, organization_id, group_id, name,
                     collection_mode[push|pull], scan_interval,
                     stale_after_days?, private_package_patterns,
                     owner_user_id?, provider_connection_id?, repo_ref?)
role_assignment     (user_id, organization_id, role[admin|maintainer|reader],
                     scope_type[organization|group|project], scope_id)
provider_connection (id, organization_id, provider, credentials_encrypted)
ingest_token        (id, project_id, token_prefix, token_hash,
                     created_by?, expires_at?, revoked_at?, last_used_at?)

-- Inventário
snapshot            (id, organization_id, project_id, commit_sha,
                     content_hash, source, received_at)
package_version     (id, purl, ecosystem, name, version)     -- global, único por purl
snapshot_component  (snapshot_id, package_version_id,
                     is_direct, is_dev, manifest_path?, introduced_by?)

-- Vulnerabilidades (globais, sem tenant)
advisory            (id, canonical_id, aliases, severity,
                     cvss_vector?, cvss_score?, epss?, in_kev,
                     published_at, modified_at, withdrawn_at?,
                     source, source_url, license, raw)
package_advisory    (package_version_id, advisory_id, fixed_version?)

-- Resultado por projeto e auditoria
finding             (id, organization_id, project_id,
                     package_key, package_version_id, canonical_advisory_id,
                     status[open|resolved|accepted|not_applicable|withdrawn],
                     first_seen_at, resolved_at?, due_at?,
                     accepted_expires_at?, decided_by?, justification?,
                     external_issue_url?)
finding_event       (id, organization_id, finding_id, actor_user_id?,
                     event_type, from_status?, to_status?, note?, created_at)

-- Alertas
notification_channel(id, organization_id, type[discord],
                     name, webhook_url_encrypted, target_hint)
alert_rule          (id, organization_id, project_id?, channel_id,
                     min_severity, include_kev, include_dev,
                     notify_onboarding)     -- project_id null = padrão da org
notification_log    (id, finding_id, channel_id, event_type,
                     notified_state, sent_at)

source_sync         (source, last_synced_at, cursor)
```

### Relacionamentos e decisões

- `organization` 1—N `client_group` 1—N `project`. Todo projeto pertence a exatamente um grupo.
- `organization_id` é mantido diretamente nas tabelas principais (`project`, `snapshot`, `finding`, `finding_event`, `alert_rule`) para simplificar consultas e viabilizar **Row-Level Security (RLS)** no Postgres, reduzindo o risco de vazamento entre clientes.
- `role_assignment` cobre os três níveis numa tabela só. Para saber se alguém acessa um projeto, procura-se atribuição no projeto, no grupo dele ou na organização.
- `project` 1—N `snapshot` N—N `package_version` (via `snapshot_component`). O snapshot mais recente é o inventário vigente. `content_hash` permite descartar reenvios idênticos.
- **`package_version` e `package_advisory` são globais.** Normalizados por `purl` (resolvendo diferenças de case/namespace entre Maven, npm, PyPI e NuGet). Saber se `lodash 4.17.20` é afetado por um aviso não depende do cliente: calcula-se uma vez e todos os projetos reaproveitam.
- `snapshot_component` guarda `is_dev` (produção vs. desenvolvimento), `manifest_path` (útil em monorepos) e `introduced_by` (dependência direta que puxou a transitiva, extraída do grafo do CycloneDX).
- `advisory.canonical_id` agrupa múltiplos avisos da mesma vulnerabilidade (ex.: `GHSA-*` e `PYSEC-*` sob o mesmo `CVE-*`) para evitar achados duplicados.
- `finding` é único por `(project_id, package_key, canonical_advisory_id)` — onde `package_key` identifica `(ecosystem, name)` sem a versão. Assim, um update de patch que mantém a vulnerabilidade atualiza `package_version_id` sem perder decisões de `accepted` ou `not_applicable`.
- `finding_event` registra toda transição de status (abertura, aceitação, expiração, resolução, reabertura por rollback) para trilha de auditoria e relatórios de compliance.
- `alert_rule` usa FK em `project_id` (nula = padrão da organização) em vez de `scope_type`/`scope_id` polimórfico, para ter integridade referencial e cascata ao excluir o projeto. Regras do projeto **sobrescrevem** as da organização (se o projeto tiver alguma, as padrão são ignoradas). O escopo de grupo entra depois como uma coluna `group_id`. Excluir um canal em uso é bloqueado (`ON DELETE RESTRICT`), para que um projeto não volte silenciosamente aos padrões da organização.
- `notification_log` guarda o `notified_state` (JSONB com severidade, `in_kev`, existência de correção) para garantir deduplicação real e controle de `digest`.

### Job agendado

O fluxo do job depende do modo de cruzamento adotado:

**Modo API do OSV (piloto e MVP)**

1. Atualizar feeds globais de **CISA KEV** e **EPSS** (para os CVEs conhecidos no banco) e registrar em `source_sync`.
2. Coletar todos os `package_version` distintos presentes nos snapshots vigentes dos projetos, excluindo os que casam com prefixos privados configurados.
3. Consultar `POST /v1/querybatch` no OSV em lotes (até 1.000 pacotes por requisição), recebendo pares `(id, modified)`.
4. Buscar detalhes (`GET /v1/vulns/{id}`) apenas para avisos novos ou cujo `modified` mudou desde o que está salvo; calcular score CVSS, resolver `canonical_id` via `aliases`, cruzar `CVE-*` com KEV/EPSS e atualizar `advisory` e `package_advisory` (incluindo `withdrawn_at` e `fixed_version`).
5. Reconciliar `finding` nos projetos cujo snapshot vigente contém o pacote: abrir novos, atualizar `package_version_id`, marcar `withdrawn` se o aviso foi retirado, reabrir `accepted` expirados (`accepted_expires_at < now()`), registrando transições em `finding_event`.
6. Avaliar regras de alerta e projetos com inventário obsoleto; notificar apenas o que mudou em relação ao `notification_log`.

**Modo offline (quando privacidade total de pacotes internos ou escala exigir)**

- O worker mantém a base offline do OSV sincronizada localmente e executa `osv-scanner --offline` sobre os componentes ativos, sem enviar nenhum nome de pacote para fora. Os passos de enriquecimento (KEV/EPSS), reconciliação de `finding` e alertas permanecem idênticos.

---

## 10. Hospedagem

- **Piloto / validação inicial**: local com Docker Compose (um processo da aplicação + Postgres).
- **Demonstração para o time**: uma instância EC2 na AWS com Docker Compose (API, worker e Postgres).
- **Produto (AWS — região `sa-east-1`, São Paulo)**: contêineres da aplicação (API servindo também o frontend estático + worker sempre ativo), **Amazon RDS for PostgreSQL** gerenciado e **AWS KMS** para criptografar tokens e webhooks.

O worker precisa ficar sempre ligado ou ser disparado por agendamento (ex.: serviço contínuo em ECS ou EventBridge).

A escolha pela **AWS em região brasileira (`sa-east-1`)** atende clientes regulados (PCI DSS / BACEN), facilitando a avaliação de fornecedor com dados hospedados no Brasil em nuvem auditada.

---

## 11. Funcionalidade futura: detecção de segredos vazados

Detectar chaves de API, credenciais de banco e senhas commitadas nos repositórios. Fica fora do modelo inicial para não acoplar requisitos diferentes ao MVP de dependências.

Diferenças importantes em relação a dependências:

- **Exige ler o código todo e o histórico do git**, o oposto do "sem acesso ao código". A forma de preservar o princípio é rodar o scanner (Gitleaks ou TruffleHog) **no CI do cliente**, enviando apenas os achados.
- **Disparo diferente no CI**: ao contrário de dependências (que rodam no push da `main`), segredos precisam rodar em **PRs e em todos os branches** — uma credencial commitada em uma feature branch já vazou no remoto.
- **Proteção da impressão digital do segredo**: o segredo nunca é enviado nem armazenado. Para deduplicar e reconhecer a mesma credencial em vários repositórios da mesma empresa sem permitir ataques de dicionário/força bruta offline sobre senhas curtas, usar **HMAC-SHA256 com uma chave secreta por organização** (nunca hash simples sem chave).

Outros pontos de desenho:

- A correção é **rotacionar a credencial**, não apagar o commit. O achado só fecha quando alguém confirma a rotação.
- O histórico importa: a primeira execução varre o histórico; as seguintes, só os commits novos.
- Falsos positivos são frequentes (chaves de exemplo, fixtures de teste). É preciso o estado "falso positivo" e uma lista de exceções por projeto.
- O TruffleHog consegue verificar se a credencial ainda está ativa, o que serve de prioridade (ativa > não verificada). Essa verificação roda no CI do cliente.
- Alerta sempre imediato: um segredo exposto não espera o resumo diário.
- O GitHub já oferece secret scanning e push protection (pago para repositórios privados). O valor aqui é, de novo, a visão consolidada entre clientes e provedores.

No modelo de dados, entra depois como uma tabela `secret_finding` ligada a `project` (e `organization_id`), com sua própria máquina de estados e os mesmos canais de alerta.

---

## 12. Fases sugeridas

1. **Referência e validação**: rodar o OWASP Dependency-Track internamente em alguns projetos para mapear lacunas reais de UX, fluxo de correção e relatórios que o motor próprio do Warden deve superar.
2. **Piloto local (Postgres em Docker, processo único)**: push de SBOM, OSV via API (com filtro de prefixos privados) + KEV + EPSS, deduplicação de aliases, fila priorizada (com `is_dev` e cadeia transitiva), um webhook com resumo de onboarding.
3. **Versão para o time**: organização, grupos, projetos, papéis, login OIDC, worker separado, regras de alerta + digest + inventário obsoleto, trilha de auditoria (`finding_event`), **SLAs e relatórios por cliente (PDF/CSV)**.
4. **Modo pull e cruzamento offline**: GitHub App, token de projeto do GitLab e suporte a `osv-scanner --offline` para privacidade total de pacotes internos.
5. **Produto**: multi-organização com RLS, cobrança, integração com issue trackers (Jira, Linear, GitHub/GitLab Issues), OIDC no CI para eliminar tokens estáticos.
6. **Segredos vazados.**

---

## 13. Decisões futuras (fora do escopo inicial)

Todas as decisões arquiteturais e de escopo para o piloto e o MVP estão definidas. Ficam para avaliação futura:

- **Acesso do cliente final ao painel**: hoje o uso é exclusivamente interno (clientes recebem relatórios exportados); se o acesso de `Leitor` for aberto depois, definir quais dados ficam restritos à equipe interna (comentários internos, justificativas técnicas, histórico de SLA).
- **Revisão dos prazos padrão de SLA e risco aceito**: ajustar os valores iniciais conforme o uso real com clientes e exigências específicas de auditoria.
- **Subprojetos isolados em monorepos**: caso algum cliente passe a exigir responsáveis, canais ou SLAs distintos dentro de um mesmo repositório, avaliar suporte opcional a múltiplos projetos por repositório (filtrados por subpasta).

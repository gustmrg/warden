import type {
  Advisory,
  AlertRule,
  Channel,
  CleanDependency,
  Ecosystem,
  Finding,
  Group,
  LeakedSecret,
  Project,
  Source,
  User,
} from '@/types/domain'

export const groups: Group[] = [
  { id: 'aurora', name: 'Banco Aurora', compliance: 'PCI DSS · BACEN' },
  { id: 'vertice', name: 'Seguradora Vértice', compliance: 'SUSEP · Interno' },
  { id: 'interno', name: 'Interno', compliance: 'Interno' },
]

export const projects: Project[] = [
  { id: 'aurora-pag', group: 'aurora', name: 'aurora-pagamentos-api', eco: 'NuGet', provider: 'GitHub', mode: 'push', interval: 6, owner: 'carlos', inventory: '2026-11-22', commit: 'a41f9c2', privatePatterns: 'Aurora.*, BancoAurora.*', staleDays: 30 },
  { id: 'aurora-web', group: 'aurora', name: 'aurora-app-web', eco: 'npm', provider: 'GitHub', mode: 'push', interval: 12, owner: 'carlos', inventory: '2026-11-23', commit: '7be03d1', privatePatterns: '@aurora/*', staleDays: 30 },
  { id: 'aurora-conc', group: 'aurora', name: 'aurora-conciliacao', eco: 'Maven', provider: 'GitLab', mode: 'pull', interval: 6, owner: 'carlos', inventory: '2026-11-19', commit: 'c90e7aa', privatePatterns: 'br.com.aurora:*', staleDays: 30 },
  { id: 'vertice-portal', group: 'vertice', name: 'vertice-portal', eco: 'npm', provider: 'GitHub', mode: 'pull', interval: 24, owner: 'rafael', inventory: '2026-11-21', commit: '19d4b6e', privatePatterns: '@vertice/*', staleDays: 30 },
  { id: 'vertice-sin', group: 'vertice', name: 'vertice-sinistros-api', eco: 'Go', provider: 'GitLab', mode: 'push', interval: 12, owner: 'rafael', inventory: '2026-11-20', commit: 'e2a7715', privatePatterns: 'gitlab.vertice.internal/*', staleDays: 30 },
  { id: 'interno-okr', group: 'interno', name: 'interno-okr', eco: 'PyPI', provider: 'GitHub', mode: 'push', interval: 24, owner: 'ana', inventory: '2026-08-21', commit: '5fd1c08', privatePatterns: 'empresa-*', staleDays: 30 },
]

export const users: User[] = [
  { id: 'ana', initials: 'AR', name: 'Ana Ribeiro', email: 'ana@exemplo.dev', roles: [{ role: 'admin', scope: 'org' }] },
  { id: 'carlos', initials: 'CM', name: 'Carlos Menezes', email: 'carlos@exemplo.dev', roles: [{ role: 'maintainer', scope: 'group', id: 'aurora' }] },
  { id: 'rafael', initials: 'RD', name: 'Rafael Dias', email: 'rafael@exemplo.dev', roles: [{ role: 'maintainer', scope: 'group', id: 'vertice' }] },
  { id: 'julia', initials: 'JT', name: 'Júlia Tavares', email: 'julia@exemplo.dev', roles: [{ role: 'reader', scope: 'project', id: 'aurora-web' }] },
  { id: 'bruno', initials: 'BS', name: 'Bruno Sato', email: 'bruno@exemplo.dev', roles: [{ role: 'reader', scope: 'project', id: 'vertice-sin' }, { role: 'reader', scope: 'project', id: 'interno-okr' }] },
]

export const advisories: Record<string, Advisory> = {
  'CVE-2021-44228': { title: 'Execução remota de código via JNDI (Log4Shell)', sev: 'critical', cvss: 10.0, epss: 0.94, kev: true, published: '2021-12-10', aliases: ['GHSA-jfh8-c2jp-5v3q'], text: 'Mensagens de log controladas por um atacante podem carregar e executar código de servidores LDAP externos.' },
  'CVE-2022-22965': { title: 'Execução remota de código por data binding (Spring4Shell)', sev: 'critical', cvss: 9.8, epss: 0.94, kev: true, published: '2022-03-31', aliases: ['GHSA-36p3-wjmg-h94x'], text: 'Aplicações Spring MVC ou WebFlux em JDK 9+ podem ser exploradas por meio de data binding.' },
  'CVE-2023-44487': { title: 'Negação de serviço HTTP/2 (Rapid Reset)', sev: 'high', cvss: 7.5, epss: 0.91, kev: true, published: '2023-10-10', aliases: ['GO-2023-2102'], text: 'O cancelamento rápido de streams HTTP/2 permite esgotar recursos do servidor.' },
  'CVE-2024-21907': { title: 'Negação de serviço ao desserializar JSON muito aninhado', sev: 'high', cvss: 7.5, epss: 0.01, kev: false, published: '2024-01-03', aliases: ['GHSA-5crp-9r3c-p9vr'], text: 'Entradas com aninhamento profundo causam estouro de pilha ou alto consumo de CPU e memória.' },
  'CVE-2024-43485': { title: 'Negação de serviço na desserialização com JsonExtensionData', sev: 'high', cvss: 7.5, epss: 0.004, kev: false, published: '2024-10-08', aliases: ['GHSA-8g4q-xg66-9fp4'], text: 'Desserializar entrada em um modelo com propriedade de extensão pode esgotar recursos.' },
  'CVE-2021-23337': { title: 'Injeção de comando na função template', sev: 'high', cvss: 7.2, epss: 0.02, kev: false, published: '2021-02-15', aliases: ['GHSA-35jh-r3h4-6jhm'], text: 'A função template permite injeção de código quando recebe opções controladas pelo usuário.' },
  'CVE-2024-4068': { title: 'Consumo descontrolado de memória ao expandir padrões', sev: 'high', cvss: 7.5, epss: 0.002, kev: false, published: '2024-05-14', aliases: ['GHSA-grv7-fg5c-xmjg'], text: 'Padrões com chaves desbalanceadas levam a alocação excessiva de memória.' },
  'CVE-2023-45857': { title: 'Vazamento do token XSRF para hosts de terceiros', sev: 'medium', cvss: 6.5, epss: 0.003, kev: false, published: '2023-11-08', aliases: ['GHSA-wf5p-g6vw-rhxx'], text: 'O cabeçalho X-XSRF-TOKEN é incluído em requisições para qualquer host.' },
  'CVE-2023-32681': { title: 'Vazamento do cabeçalho Proxy-Authorization em redirecionamentos', sev: 'medium', cvss: 6.1, epss: 0.06, kev: false, published: '2023-05-26', aliases: ['PYSEC-2023-74'], text: 'Credenciais de proxy podem ser reenviadas ao servidor de destino em redirecionamentos HTTPS.' },
  'CVE-2024-47764': { title: 'Caracteres fora do permitido em nome, caminho e domínio de cookie', sev: 'low', cvss: null, epss: 0.001, kev: false, published: '2024-10-04', aliases: ['GHSA-pxg6-pf52-xh8x'], text: 'Valores não validados permitem alterar outros campos do cookie.' },
}

export const initialFindings: Finding[] = [
  { id: 'f1', project: 'aurora-conc', adv: 'CVE-2021-44228', pkg: 'org.apache.logging.log4j:log4j-core', ver: '2.14.1', fix: '2.17.1', direct: false, dev: false, via: 'spring-boot-starter-log4j2', manifest: 'services/conciliacao/pom.xml', ticket: 'AUR-412', status: 'open', seen: '2026-11-19', events: [{ date: '2026-11-19', text: 'Detectada no inventário do commit c90e7aa' }] },
  { id: 'f2', project: 'aurora-conc', adv: 'CVE-2022-22965', pkg: 'org.springframework:spring-beans', ver: '5.3.17', fix: '5.3.18', direct: true, dev: false, via: null, manifest: 'services/conciliacao/pom.xml', ticket: 'AUR-413', status: 'open', seen: '2026-11-19', events: [{ date: '2026-11-19', text: 'Detectada no inventário do commit c90e7aa' }] },
  { id: 'f3', project: 'aurora-pag', adv: 'CVE-2024-21907', pkg: 'Newtonsoft.Json', ver: '12.0.3', fix: '13.0.1', direct: true, dev: false, via: null, manifest: 'src/Pagamentos.Api/packages.lock.json', ticket: null, status: 'open', seen: '2026-10-18', events: [{ date: '2026-10-18', text: 'Detectada no inventário do commit 9c01e4a' }] },
  { id: 'f4', project: 'aurora-pag', adv: 'CVE-2024-43485', pkg: 'System.Text.Json', ver: '8.0.4', fix: '8.0.5', direct: false, dev: false, via: 'Microsoft.AspNetCore.Authentication.JwtBearer', manifest: 'src/Pagamentos.Api/packages.lock.json', ticket: null, status: 'open', seen: '2026-10-30', events: [{ date: '2026-10-30', text: 'Detectada no inventário do commit 38a4b21' }] },
  { id: 'f5', project: 'aurora-web', adv: 'CVE-2021-23337', pkg: 'lodash', ver: '4.17.20', fix: '4.17.21', direct: true, dev: false, via: null, manifest: 'apps/web/package-lock.json', ticket: null, status: 'open', seen: '2026-11-04', events: [{ date: '2026-11-04', text: 'Detectada no inventário do commit 12af009' }] },
  { id: 'f6', project: 'aurora-web', adv: 'CVE-2023-45857', pkg: 'axios', ver: '1.5.1', fix: '1.6.0', direct: true, dev: false, via: null, manifest: 'apps/web/package-lock.json', ticket: null, status: 'open', seen: '2026-11-04', events: [{ date: '2026-11-04', text: 'Detectada no inventário do commit 12af009' }] },
  { id: 'f7', project: 'aurora-web', adv: 'CVE-2024-4068', pkg: 'braces', ver: '3.0.2', fix: '3.0.3', direct: false, dev: true, via: 'vitest → chokidar', manifest: 'apps/web/package-lock.json', ticket: null, status: 'resolved', seen: '2026-11-04', resolved: '2026-11-23', events: [{ date: '2026-11-04', text: 'Detectada no inventário do commit 12af009' }, { date: '2026-11-23', text: 'Resolvida automaticamente no commit 7be03d1' }] },
  { id: 'f8', project: 'vertice-portal', adv: 'CVE-2021-23337', pkg: 'lodash', ver: '4.17.20', fix: '4.17.21', direct: false, dev: true, via: 'vite-plugin-svg-icons', manifest: 'packages/portal/package-lock.json', ticket: null, status: 'accepted', seen: '2026-09-01', by: 'rafael', expires: '2026-11-28', why: 'Usado só no build; a função template não recebe entrada de usuário. Revisar na migração para o Vite 7.', events: [{ date: '2026-09-01', text: 'Detectada no inventário' }, { date: '2026-09-02', text: 'Risco aceito por Rafael Dias (expira em 28/11/2026)' }] },
  { id: 'f9', project: 'vertice-portal', adv: 'CVE-2024-47764', pkg: 'cookie', ver: '0.5.0', fix: '0.7.0', direct: false, dev: true, via: 'msw', manifest: 'packages/portal/package-lock.json', ticket: null, status: 'open', seen: '2026-10-12', events: [{ date: '2026-10-12', text: 'Detectada no inventário do commit 19d4b6e' }] },
  { id: 'f10', project: 'vertice-portal', adv: 'CVE-2023-45857', pkg: 'axios', ver: '1.5.1', fix: '1.6.0', direct: true, dev: false, via: null, manifest: 'packages/portal/package-lock.json', ticket: null, status: 'open', seen: '2026-10-12', events: [{ date: '2026-10-12', text: 'Detectada no inventário do commit 19d4b6e' }] },
  { id: 'f11', project: 'vertice-sin', adv: 'CVE-2023-44487', pkg: 'golang.org/x/net', ver: '0.15.0', fix: '0.17.0', direct: false, dev: false, via: 'google.golang.org/grpc', manifest: 'go.mod', ticket: 'VRT-108', status: 'open', seen: '2026-11-20', events: [{ date: '2026-11-20', text: 'Detectada no inventário do commit e2a7715' }] },
  { id: 'f12', project: 'interno-okr', adv: 'CVE-2023-32681', pkg: 'requests', ver: '2.30.0', fix: '2.31.0', direct: true, dev: false, via: null, manifest: 'poetry.lock', ticket: null, status: 'open', seen: '2026-08-21', events: [{ date: '2026-08-21', text: 'Detectada no inventário do commit 5fd1c08' }] },
]

export const cleanDeps: Record<Ecosystem, CleanDependency[]> = {
  NuGet: [['Dapper', '2.1.35', true, false], ['Serilog', '4.0.1', true, false], ['Polly', '8.4.1', true, false], ['xunit', '2.9.2', true, true]],
  npm: [['react', '19.1.0', true, false], ['zod', '3.23.8', true, false], ['vite', '6.0.3', true, true], ['picocolors', '1.1.0', false, true]],
  Maven: [['com.fasterxml.jackson.core:jackson-databind', '2.17.2', true, false], ['org.postgresql:postgresql', '42.7.4', true, false], ['org.slf4j:slf4j-api', '2.0.13', false, false]],
  Go: [['github.com/go-chi/chi/v5', '5.1.0', true, false], ['github.com/jackc/pgx/v5', '5.7.1', true, false], ['golang.org/x/sync', '0.8.0', false, false]],
  PyPI: [['fastapi', '0.115.0', true, false], ['pydantic', '2.9.2', true, false], ['pytest', '8.3.3', true, true]],
}

export const channels: Channel[] = [
  { id: 'c1', type: 'Slack', name: '#seguranca' },
  { id: 'c2', type: 'Discord', name: '#aurora-alertas' },
  { id: 'c3', type: 'Slack', name: '#vertice-dev' },
]

export const rules: AlertRule[] = [
  { scope: 'Organização', target: 'Padrão para todos os projetos', channel: 'c1', when: 'No KEV, crítica em produção ou risco aceito expirado', mode: 'Imediato' },
  { scope: 'Organização', target: 'Padrão para todos os projetos', channel: 'c1', when: 'Alta ou superior · aviso 7d antes de expiração', mode: 'Resumo diário' },
  { scope: 'Grupo', target: 'Banco Aurora', channel: 'c2', when: 'Alta ou superior em produção', mode: 'Imediato' },
  { scope: 'Projeto', target: 'vertice-portal', channel: 'c3', when: 'Inventário obsoleto (> 30 dias)', mode: 'Resumo diário' },
]

export const sources: Source[] = [
  { name: 'OSV.dev', role: 'Base principal de avisos por purl / pacote e versão (com filtro de prefixos privados)', sync: '23/11/2026 06:00', info: '312 avisos novos ou alterados nas últimas 24h · aliases canonizados' },
  { name: 'CISA KEV', role: 'Priorização: exploração ativa confirmada (cruzada via CVE)', sync: '23/11/2026 06:00', info: '2 entradas novas nas últimas 24h' },
  { name: 'EPSS (FIRST.org)', role: 'Priorização: probabilidade de exploração em 30 dias (cruzada via CVE)', sync: '23/11/2026 04:30', info: 'Pontuações atualizadas diariamente' },
]

export const secrets: LeakedSecret[] = [
  { project: 'aurora-pag', rule: 'String de conexão de banco', file: 'src/Api/appsettings.Production.json:12', masked: 'Server=db-prod;Password=••••••••', commit: 'a41f9c2', active: 'Ativa', seen: '2026-11-22' },
  { project: 'vertice-portal', rule: 'Chave de acesso AWS', file: 'scripts/deploy.sh:8', masked: 'AKIA••••••••••••3F2Q', commit: '0c3e9d4', active: 'Ativa', seen: '2026-11-18' },
  { project: 'aurora-web', rule: 'Token de API genérico', file: 'src/mocks/handlers.ts:41', masked: 'sk_test_••••••••', commit: '7be03d1', active: 'Não verificada', seen: '2026-11-23' },
]

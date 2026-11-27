import { formatDate } from '@/lib/dates'
import { SEVERITY_LABEL, byPriority, getAdvisory, getGroup, getProject, slaInfo } from '@/lib/domain'
import type { Advisory, Finding, Project, Severity } from '@/types/domain'

const SEV_ORDER: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }

export interface PackageGroup {
  key: string
  projectId: string
  projectName: string
  pkg: string
  eco: string
  ver: string
  recommendedFix: string
  dev: boolean
  direct: boolean
  via: string | null
  manifest: string
  maxSev: Severity
  hasKev: boolean
  maxEpss: number
  primaryFinding: Finding
  findings: Finding[]
}

export function hasFixVersion(fix: string | null | undefined): boolean {
  return Boolean(fix && fix.trim() && fix.trim().toLowerCase() !== 'no fix')
}

export function groupFindingsByPackage(findings: Finding[]): PackageGroup[] {
  const map = new Map<string, Finding[]>()
  for (const f of findings) {
    const key = `${f.project}::${f.pkg}::${f.ver}`
    const arr = map.get(key) ?? []
    arr.push(f)
    map.set(key, arr)
  }

  const groups: PackageGroup[] = []
  for (const [key, items] of map) {
    items.sort(byPriority)
    const primary = items[0]!
    const project = getProject(primary.project)
    let maxSev: Severity = 'unknown'
    let hasKev = false
    let maxEpss = 0
    const fixes: string[] = []

    for (const item of items) {
      const adv = getAdvisory(item.adv)
      if (SEV_ORDER[adv.sev] > SEV_ORDER[maxSev]) maxSev = adv.sev
      if (adv.kev) hasKev = true
      if (adv.epss > maxEpss) maxEpss = adv.epss
      if (hasFixVersion(item.fix)) fixes.push(item.fix)
    }

    // Pick highest semver-like fix string so one upgrade resolves all CVEs in the group
    fixes.sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
    const recommendedFix = fixes[fixes.length - 1] ?? 'no fix'

    groups.push({
      key,
      projectId: primary.project,
      projectName: project.name,
      pkg: primary.pkg,
      eco: primary.eco ?? project.eco,
      ver: primary.ver,
      recommendedFix,
      dev: items.every((i) => i.dev),
      direct: items.some((i) => i.direct),
      via: primary.via,
      manifest: primary.manifest,
      maxSev,
      hasKev,
      maxEpss,
      primaryFinding: primary,
      findings: items,
    })
  }

  return groups.sort((a, b) => byPriority(a.primaryFinding, b.primaryFinding))
}

export interface AdvisoryGroup {
  adv: string
  advisory: Advisory
  projectIds: string[]
  projectNames: string[]
  packages: string[]
  hasProd: boolean
  hasOverdue: boolean
  primaryFinding: Finding
  findings: Finding[]
}

export function groupFindingsByAdvisory(findings: Finding[]): AdvisoryGroup[] {
  const map = new Map<string, Finding[]>()
  for (const f of findings) {
    const arr = map.get(f.adv) ?? []
    arr.push(f)
    map.set(f.adv, arr)
  }

  const groups: AdvisoryGroup[] = []
  for (const [adv, items] of map) {
    items.sort(byPriority)
    const primary = items[0]!
    const projectIds: string[] = []
    const projectNames: string[] = []
    const packages: string[] = []
    const seenProjects = new Set<string>()
    const seenPackages = new Set<string>()
    let hasProd = false
    let hasOverdue = false

    for (const item of items) {
      if (!seenProjects.has(item.project)) {
        seenProjects.add(item.project)
        projectIds.push(item.project)
        projectNames.push(getProject(item.project).name)
      }
      if (!seenPackages.has(item.pkg)) {
        seenPackages.add(item.pkg)
        packages.push(item.pkg)
      }
      if (!item.dev) hasProd = true
      if (item.status === 'open' && slaInfo(item)?.overdue) hasOverdue = true
    }

    groups.push({
      adv,
      advisory: getAdvisory(adv),
      projectIds,
      projectNames,
      packages,
      hasProd,
      hasOverdue,
      primaryFinding: primary,
      findings: items,
    })
  }

  return groups.sort(
    (a, b) =>
      byPriority(a.primaryFinding, b.primaryFinding) ||
      b.projectIds.length - a.projectIds.length ||
      a.adv.localeCompare(b.adv),
  )
}

/**
 * Gera um comando determinístico de atualização para dependências diretas com versão corrigida.
 * Retorna null para dependências transitivas ou ecossistemas sem comando seguro único,
 * evitando sugerir a instalação direta de um pacote transitivo no manifesto.
 */
export function buildUpgradeCommand(input: {
  eco: string
  pkg: string
  fix: string
  direct: boolean
  dev: boolean
  manifest: string
}): string | null {
  if (!input.direct || !hasFixVersion(input.fix)) return null
  const eco = input.eco.toLowerCase()
  const manifest = input.manifest.toLowerCase()
  const fix = input.fix.trim()

  if (eco === 'npm') {
    if (manifest.includes('pnpm')) return `pnpm up ${input.pkg}@${fix}`
    if (manifest.includes('yarn')) return `yarn up ${input.pkg}@${fix}`
    return `npm install ${input.dev ? '-D ' : ''}${input.pkg}@${fix}`
  }
  if (eco === 'pypi') {
    if (manifest.includes('uv.lock')) return `uv add "${input.pkg}>=${fix}"`
    if (manifest.includes('poetry.lock')) return `poetry add "${input.pkg}@>=${fix}"`
    return `pip install "${input.pkg}>=${fix}"`
  }
  if (eco === 'go') {
    const version = fix.startsWith('v') ? fix : `v${fix}`
    return `go get ${input.pkg}@${version} && go mod tidy`
  }
  if (eco === 'nuget') {
    return `dotnet add package ${input.pkg} --version ${fix}`
  }
  if (eco === 'crates.io' || eco === 'cargo') {
    return `cargo update -p ${input.pkg} --precise ${fix}`
  }
  if (eco === 'rubygems') {
    return `bundle update ${input.pkg}`
  }
  if (eco === 'packagist') {
    return `composer require ${input.pkg}:^${fix}`
  }
  return null
}

function trimSummary(text: string, maxChars = 1200): string {
  const clean = text.trim()
  if (clean.length <= maxChars) return clean
  return `${clean.slice(0, maxChars).trimEnd()}…`
}

function formatRiskLine(adv: Advisory): string {
  const parts = [
    `Severity: ${SEVERITY_LABEL[adv.sev]}`,
    adv.cvss ? `CVSS ${adv.cvss.toFixed(1)}` : null,
    `EPSS ${(adv.epss * 100).toFixed(1)}% (30d)`,
    adv.kev ? 'CISA KEV (active exploitation)' : null,
  ].filter(Boolean)
  return parts.join(' · ')
}

function formatDependencyLine(direct: boolean, via: string | null, dev: boolean): string {
  const scope = dev ? 'devDependency' : 'Production'
  if (direct) return `Direct (${scope})`
  return via ? `Transitive via \`${via}\` (${scope})` : `Transitive (${scope})`
}

function buildRemediationInstructions(opts: {
  eco: string
  pkg: string
  ver: string
  fix: string
  direct: boolean
  via: string | null
  manifest: string
  projectName: string
  advisoryLabel: string
}): string[] {
  if (!hasFixVersion(opts.fix)) {
    return [
      `1. There is currently **no upstream fixed version** for ${opts.advisoryLabel} in \`${opts.pkg}@${opts.ver}\`.`,
      `2. Search this repository (\`${opts.projectName}\`) to determine whether the vulnerable code path or API described in the advisory is actually reachable.`,
      `3. If **reachable**, propose and implement a safe mitigation (workaround, input validation, configuration hardening, or replacing \`${opts.pkg}\`) and run tests/build.`,
      `4. If **not reachable**, draft a concise technical justification citing the inspected files and call sites so I can record this finding as **Not applicable** (or **Risk accepted** with mitigating controls) in Warden.`,
    ]
  }

  if (opts.direct) {
    return [
      `1. Inspect \`${opts.manifest}\` and upgrade \`${opts.pkg}\` from \`${opts.ver}\` to \`${opts.fix}\` (or the latest compatible version >= \`${opts.fix}\`).`,
      `2. Check for breaking changes between \`${opts.ver}\` and \`${opts.fix}\` and adapt any affected code in this repository.`,
      `3. Update the lockfile and run the project's typecheck, build, and test suite.`,
      `4. Verify in the lockfile that \`${opts.pkg}\` resolves to \`>= ${opts.fix}\` and summarize the changes made.`,
    ]
  }

  const ecoHint =
    opts.eco.toLowerCase() === 'npm'
      ? '`overrides` (npm/pnpm) or `resolutions` (yarn)'
      : opts.eco.toLowerCase() === 'go'
        ? '`go get` / `replace` in `go.mod`'
        : opts.eco.toLowerCase() === 'nuget'
          ? 'an explicit `<PackageReference>` pin'
          : 'an ecosystem-appropriate version constraint / override'

  const parentStep = opts.via
    ? `2. First check whether upgrading the parent dependency \`${opts.via}\` pulls in \`${opts.pkg} >= ${opts.fix}\` cleanly.`
    : `2. First check which direct dependency pulls in \`${opts.pkg}@${opts.ver}\` and whether upgrading that parent resolves \`${opts.pkg}\` to \`>= ${opts.fix}\`.`

  return [
    `1. Inspect the dependency tree around \`${opts.manifest}\` — \`${opts.pkg}@${opts.ver}\` is a **transitive** dependency${opts.via ? ` introduced by \`${opts.via}\`` : ''}.`,
    parentStep,
    `3. If no compatible parent update exists yet, pin \`${opts.pkg}\` to \`>= ${opts.fix}\` using ${ecoHint}.`,
    `4. Regenerate the lockfile, run typecheck/build/tests to rule out regressions, and confirm in the lockfile that no vulnerable version of \`${opts.pkg}\` remains.`,
  ]
}

export function buildFindingPrompt(finding: Finding, advisory: Advisory, project: Project): string {
  const eco = finding.eco ?? project.eco
  const sla = slaInfo(finding)
  const fix = hasFixVersion(finding.fix) ? finding.fix : 'No fixed version available'
  const aliases = advisory.aliases.length > 0 ? ` (aliases: ${advisory.aliases.join(', ')})` : ''
  const cmd = buildUpgradeCommand({
    eco,
    pkg: finding.pkg,
    fix: finding.fix,
    direct: finding.direct,
    dev: finding.dev,
    manifest: finding.manifest,
  })

  const lines = [
    hasFixVersion(finding.fix)
      ? `Remediate the following dependency vulnerability reported by Warden in \`${project.name}\`:`
      : `Investigate reachability and mitigation for the following vulnerability (no upstream fix yet) reported by Warden in \`${project.name}\`:`,
    '',
    '## Context',
    `- **Project:** ${project.name}${project.repoRef ? ` (${project.repoRef})` : ''}`,
    `- **Package:** \`${finding.pkg}\` (${eco})`,
    `- **Installed version:** \`${finding.ver}\``,
    `- **Target fixed version:** \`${fix}\``,
    `- **Dependency:** ${formatDependencyLine(finding.direct, finding.via, finding.dev)}`,
    `- **Manifest:** \`${finding.manifest}\``,
    `- **Advisory:** ${finding.adv}${aliases} — ${advisory.title}`,
    `- **Risk:** ${formatRiskLine(advisory)}`,
    sla
      ? `- **SLA due date:** ${formatDate(sla.due)} (${sla.overdue ? `overdue by ${Math.abs(sla.left)}d` : `${sla.left}d remaining`})`
      : null,
    advisory.sourceUrl ? `- **Reference:** ${advisory.sourceUrl}` : null,
    cmd ? `- **Suggested command:** \`${cmd}\`` : null,
    '',
    '## Advisory summary',
    trimSummary(advisory.text),
    '',
    '## Instructions',
    ...buildRemediationInstructions({
      eco,
      pkg: finding.pkg,
      ver: finding.ver,
      fix: finding.fix,
      direct: finding.direct,
      via: finding.via,
      manifest: finding.manifest,
      projectName: project.name,
      advisoryLabel: finding.adv,
    }),
  ]

  return lines.filter((l): l is string => l !== null).join('\n')
}

export function buildPackageGroupPrompt(group: PackageGroup, project: Project): string {
  const fix = hasFixVersion(group.recommendedFix) ? group.recommendedFix : 'No fixed version available'
  const cmd = buildUpgradeCommand({
    eco: group.eco,
    pkg: group.pkg,
    fix: group.recommendedFix,
    direct: group.direct,
    dev: group.dev,
    manifest: group.manifest,
  })

  const advisoryLines = group.findings.map((f) => {
    const a = getAdvisory(f.adv)
    const kev = a.kev ? ' [KEV]' : ''
    const fixNote = hasFixVersion(f.fix) ? `fix >= ${f.fix}` : 'no fix'
    return `- **${f.adv}**${kev} (${SEVERITY_LABEL[a.sev]}, EPSS ${(a.epss * 100).toFixed(1)}%, ${fixNote}): ${a.title}`
  })

  const lines = [
    hasFixVersion(group.recommendedFix)
      ? `Remediate all ${group.findings.length} open vulnerabilities in \`${group.pkg}\` for \`${project.name}\` in a single upgrade:`
      : `Investigate reachability and mitigation for ${group.findings.length} open vulnerabilities in \`${group.pkg}\` (no upstream fix) in \`${project.name}\`:`,
    '',
    '## Context',
    `- **Project:** ${project.name}${project.repoRef ? ` (${project.repoRef})` : ''}`,
    `- **Package:** \`${group.pkg}\` (${group.eco})`,
    `- **Installed version:** \`${group.ver}\``,
    `- **Recommended target version:** \`${fix}\``,
    `- **Dependency:** ${formatDependencyLine(group.direct, group.via, group.dev)}`,
    `- **Manifest:** \`${group.manifest}\``,
    cmd ? `- **Suggested command:** \`${cmd}\`` : null,
    '',
    `## Advisories (${group.findings.length})`,
    ...advisoryLines,
    '',
    '## Instructions',
    ...buildRemediationInstructions({
      eco: group.eco,
      pkg: group.pkg,
      ver: group.ver,
      fix: group.recommendedFix,
      direct: group.direct,
      via: group.via,
      manifest: group.manifest,
      projectName: project.name,
      advisoryLabel: `${group.findings.length} advisory(ies) (${group.findings.map((f) => f.adv).join(', ')})`,
    }),
  ]

  return lines.filter((l): l is string => l !== null).join('\n')
}

export function buildProjectBatchPrompt(
  project: Project,
  openFindings: Finding[],
  scope: 'priority' | 'all',
): { prompt: string; packageCount: number; findingCount: number } {
  const priorityFiltered = openFindings.filter((f) => {
    if (f.dev) return false
    const a = getAdvisory(f.adv)
    return a.kev || a.sev === 'critical' || a.sev === 'high'
  })

  const selected = scope === 'priority' && priorityFiltered.length > 0 ? priorityFiltered : openFindings
  const groups = groupFindingsByPackage(selected)

  const headerScope =
    scope === 'priority' && priorityFiltered.length > 0
      ? 'priority production vulnerabilities (CISA KEV, Critical, and High)'
      : 'open vulnerabilities'

  const items = groups.map((g, idx) => {
    const cveList = g.findings.map((f) => f.adv).join(', ')
    const fixLabel = hasFixVersion(g.recommendedFix) ? `upgrade to \`>= ${g.recommendedFix}\`` : 'no upstream fix (check reachability)'
    const dep = g.direct ? 'direct' : g.via ? `transitive via \`${g.via}\`` : 'transitive'
    const kev = g.hasKev ? ' · **CISA KEV**' : ''
    const dev = g.dev ? ' · devDependency' : ''
    return `${idx + 1}. **\`${g.pkg}@${g.ver}\`** → ${fixLabel} (${SEVERITY_LABEL[g.maxSev]}${kev}${dev}; ${dep}; \`${g.manifest}\`; ${cveList})`
  })

  const prompt = [
    `Remediate the ${headerScope} reported by Warden for \`${project.name}\` (${groups.length} ${groups.length === 1 ? 'package' : 'packages'}, ${selected.length} ${selected.length === 1 ? 'vulnerability' : 'vulnerabilities'}):`,
    '',
    '## Target packages (ordered by Warden priority)',
    ...items,
    '',
    '## Workflow instructions',
    '1. Work through the list in priority order (KEV and Critical/High production packages first).',
    '2. For **direct** dependencies with a fix, upgrade to the target version (or latest compatible) in the manifest.',
    '3. For **transitive** dependencies, first check if upgrading the introducing parent resolves the vulnerable version; otherwise apply an ecosystem-appropriate override/pin.',
    '4. For packages with **no upstream fix**, inspect whether the vulnerable code path is reachable in this codebase and summarize your findings so I can triage them in Warden (`Not applicable` or `Risk accepted`).',
    '5. After applying upgrades, regenerate lockfiles and run typecheck, build, and tests to confirm no regressions.',
    '6. Finish with a concise summary table of upgraded packages, lockfile verification, and any items requiring manual triage.',
  ].join('\n')

  return { prompt, packageCount: groups.length, findingCount: selected.length }
}

export function buildFindingIssueTitle(finding: Finding, project: Project): string {
  const fixPart = hasFixVersion(finding.fix) ? `${finding.ver} → ${finding.fix}` : `${finding.ver} (no fix)`
  return `[Security] ${project.name}: ${finding.pkg} ${fixPart} (${finding.adv})`
}

export function buildFindingIssueMarkdown(finding: Finding, advisory: Advisory, project: Project): string {
  const eco = finding.eco ?? project.eco
  const group = getGroup(project.group)
  const sla = slaInfo(finding)
  const fix = hasFixVersion(finding.fix) ? `\`${finding.fix}\`` : '_No fixed version available_'

  return [
    `## Vulnerability details`,
    '',
    `| Field | Value |`,
    `|---|---|`,
    `| **Project** | ${project.name} (${group.name}) |`,
    `| **Package** | \`${finding.pkg}\` (${eco}) |`,
    `| **Version** | \`${finding.ver}\` → ${fix} |`,
    `| **Dependency** | ${formatDependencyLine(finding.direct, finding.via, finding.dev)} |`,
    `| **Manifest** | \`${finding.manifest}\` |`,
    `| **Advisory** | ${advisory.sourceUrl ? `[${finding.adv}](${advisory.sourceUrl})` : finding.adv} |`,
    `| **Risk** | ${formatRiskLine(advisory)} |`,
    sla ? `| **SLA due date** | ${formatDate(sla.due)} (${sla.overdue ? `overdue by ${Math.abs(sla.left)}d` : `${sla.left}d remaining`}) |` : null,
    '',
    `## Summary`,
    '',
    trimSummary(advisory.text, 900),
    '',
    `## Remediation checklist`,
    '',
    hasFixVersion(finding.fix)
      ? `- [ ] Upgrade \`${finding.pkg}\` to \`>= ${finding.fix}\` (via direct update or parent/override)`
      : `- [ ] Verify reachability of ${finding.adv} in \`${project.name}\` and apply mitigation or triage in Warden`,
    `- [ ] Run build and automated tests`,
    `- [ ] Merge to main branch and confirm Warden marks the finding as \`resolved\` on next SBOM ingest`,
  ]
    .filter((l): l is string => l !== null)
    .join('\n')
}

export function buildPackageGroupIssueTitle(group: PackageGroup, project: Project): string {
  const fixPart = hasFixVersion(group.recommendedFix)
    ? `${group.ver} → ${group.recommendedFix}`
    : `${group.ver} (no fix)`
  const cveCount = group.findings.length === 1 ? group.primaryFinding.adv : `${group.findings.length} CVEs`
  return `[Security] ${project.name}: ${group.pkg} ${fixPart} (${cveCount})`
}

export function buildPackageGroupIssueMarkdown(group: PackageGroup, project: Project): string {
  const clientGroup = getGroup(project.group)
  const fix = hasFixVersion(group.recommendedFix) ? `\`${group.recommendedFix}\`` : '_No fixed version available_'
  const sla = slaInfo(group.primaryFinding)

  const advBullets = group.findings.map((f) => {
    const a = getAdvisory(f.adv)
    const idLink = a.sourceUrl ? `[${f.adv}](${a.sourceUrl})` : f.adv
    const kev = a.kev ? ' · **KEV**' : ''
    return `- ${idLink} (${SEVERITY_LABEL[a.sev]}${kev}, EPSS ${(a.epss * 100).toFixed(1)}%) — ${a.title}`
  })

  return [
    `## Package remediation`,
    '',
    `| Field | Value |`,
    `|---|---|`,
    `| **Project** | ${project.name} (${clientGroup.name}) |`,
    `| **Package** | \`${group.pkg}\` (${group.eco}) |`,
    `| **Version** | \`${group.ver}\` → ${fix} |`,
    `| **Dependency** | ${formatDependencyLine(group.direct, group.via, group.dev)} |`,
    `| **Manifest** | \`${group.manifest}\` |`,
    `| **Highest severity** | ${SEVERITY_LABEL[group.maxSev]}${group.hasKev ? ' · CISA KEV' : ''} |`,
    sla ? `| **Earliest SLA** | ${formatDate(sla.due)} |` : null,
    '',
    `## Advisories (${group.findings.length})`,
    '',
    ...advBullets,
    '',
    `## Checklist`,
    '',
    hasFixVersion(group.recommendedFix)
      ? `- [ ] Upgrade \`${group.pkg}\` to \`>= ${group.recommendedFix}\``
      : `- [ ] Verify reachability and apply mitigation or triage in Warden`,
    `- [ ] Run build and test suite`,
    `- [ ] Merge and confirm resolution in Warden on next SBOM ingest`,
  ]
    .filter((l): l is string => l !== null)
    .join('\n')
}

export function buildLinearNewIssueUrl(title: string, description: string): string {
  const params = new URLSearchParams({
    title,
    description: trimSummary(description, 2200),
  })
  return `https://linear.new?${params.toString()}`
}

export function buildRepoNewIssueUrl(
  repoRef: string | null | undefined,
  title: string,
  description: string,
): { label: string; url: string } | null {
  if (!repoRef) return null
  const trimmed = repoRef.trim().replace(/\.git$/, '').replace(/\/$/, '')
  if (!trimmed) return null

  const body = trimSummary(description, 2200)

  const ghMatch =
    trimmed.match(/^https?:\/\/github\.com\/([^/]+\/[^/]+)$/i) ??
    (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(trimmed) ? [trimmed, trimmed] : null)
  if (ghMatch?.[1]) {
    const params = new URLSearchParams({ title, body })
    return {
      label: 'Create in GitHub',
      url: `https://github.com/${ghMatch[1]}/issues/new?${params.toString()}`,
    }
  }

  const glMatch = trimmed.match(/^https?:\/\/(gitlab\.[^/]+)\/(.+)$/i)
  if (glMatch?.[1] && glMatch[2]) {
    const params = new URLSearchParams({
      'issue[title]': title,
      'issue[description]': body,
    })
    return {
      label: 'Create in GitLab',
      url: `https://${glMatch[1]}/${glMatch[2]}/-/issues/new?${params.toString()}`,
    }
  }

  return null
}

export function formatTicketLabel(url: string): string {
  try {
    const parsed = new URL(url)
    // Linear: https://linear.app/<team>/issue/WAR-42/...
    const linear = parsed.pathname.match(/\/issue\/([A-Z0-9]+-\d+)/i)
    if (linear?.[1]) return linear[1].toUpperCase()

    // Jira: https://org.atlassian.net/browse/SEC-123
    const jira = parsed.pathname.match(/\/browse\/([A-Z0-9]+-\d+)/i)
    if (jira?.[1]) return jira[1].toUpperCase()

    // GitHub / GitLab: /owner/repo/issues/42 or /owner/repo/-/issues/42
    const gitIssue = parsed.pathname.match(/^\/([^/]+\/[^/]+)(?:\/-)?\/issues\/(\d+)/i)
    if (gitIssue?.[1] && gitIssue[2]) return `${gitIssue[1]}#${gitIssue[2]}`

    return parsed.hostname.replace(/^www\./, '')
  } catch {
    return url
  }
}

export async function copyToClipboard(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text)
    return
  }
  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.style.position = 'fixed'
  textarea.style.opacity = '0'
  document.body.appendChild(textarea)
  textarea.select()
  document.execCommand('copy')
  document.body.removeChild(textarea)
}

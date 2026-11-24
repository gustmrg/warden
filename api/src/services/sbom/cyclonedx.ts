import { createHash } from 'node:crypto'
import { z } from 'zod'

const propertySchema = z.object({
  name: z.string(),
  value: z.string().optional(),
})

const componentSchema = z.object({
  type: z.string().optional(),
  'bom-ref': z.string().optional(),
  group: z.string().optional(),
  name: z.string(),
  version: z.string().optional(),
  purl: z.string().optional(),
  scope: z.string().optional(),
  properties: z.array(propertySchema).optional(),
})

const dependencySchema = z.object({
  ref: z.string(),
  dependsOn: z.array(z.string()).optional(),
})

export const cycloneDxSchema = z.object({
  bomFormat: z.literal('CycloneDX'),
  specVersion: z.string().optional(),
  metadata: z
    .object({
      component: componentSchema.optional(),
    })
    .optional(),
  components: z.array(componentSchema).default([]),
  dependencies: z.array(dependencySchema).default([]),
})

export type CycloneDxBom = z.infer<typeof cycloneDxSchema>

export interface ParsedComponent {
  purl: string
  ecosystem: string
  name: string
  version: string
  isDirect: boolean
  isDev: boolean
  manifestPath: string
  introducedBy: string | null
}

const PURL_TYPE_TO_ECOSYSTEM: Record<string, string> = {
  npm: 'npm',
  nuget: 'NuGet',
  pypi: 'PyPI',
  golang: 'Go',
  maven: 'Maven',
  cargo: 'crates.io',
  composer: 'Packagist',
  gem: 'RubyGems',
  pub: 'Pub',
  hex: 'Hex',
  cocoapods: 'CocoaPods',
  swift: 'SwiftURL',
}

/**
 * Faz o parse de um Package URL (purl) básico:
 * pkg:type/namespace/name@version?qualifiers#subpath
 */
export function parsePurl(rawPurl: string): {
  purl: string
  ecosystem: string
  name: string
  version: string
} | null {
  const withoutFragment = rawPurl.split('#')[0] ?? rawPurl
  const withoutQuery = withoutFragment.split('?')[0] ?? withoutFragment
  if (!withoutQuery.startsWith('pkg:')) return null

  const body = withoutQuery.slice(4)
  const atIdx = body.lastIndexOf('@')
  if (atIdx <= 0) return null

  const pathPart = body.slice(0, atIdx)
  const version = decodeURIComponent(body.slice(atIdx + 1))
  if (!version) return null

  const slashIdx = pathPart.indexOf('/')
  if (slashIdx <= 0) return null

  const type = pathPart.slice(0, slashIdx).toLowerCase()
  const rawName = decodeURIComponent(pathPart.slice(slashIdx + 1))
  if (!rawName) return null

  const ecosystem = PURL_TYPE_TO_ECOSYSTEM[type] ?? type

  // Normalização por ecossistema conforme especificação PURL/OSV
  let name = rawName
  if (type === 'pypi') {
    name = rawName.toLowerCase().replace(/[-_.]+/g, '-')
  } else if (type === 'maven') {
    // Maven usa group:artifact no OSV, mas no PURL vem group/artifact
    name = rawName.replace('/', ':')
  }

  const normalizedPurl = `pkg:${type}/${rawName}@${version}`
  return { purl: normalizedPurl, ecosystem, name, version }
}

/**
 * Verifica se o pacote casa com algum padrão de pacote privado (ex.: "@minha-org/*", "Empresa.*").
 */
export function matchesPrivatePattern(packageName: string, patterns: string[]): boolean {
  if (patterns.length === 0) return false
  const lower = packageName.toLowerCase()
  for (const raw of patterns) {
    const pattern = raw.trim().toLowerCase()
    if (!pattern) continue
    // Converte glob simples (* -> .*) em regex seguro
    const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')
    const re = new RegExp(`^${escaped}$`)
    if (re.test(lower)) return true
  }
  return false
}

export function hashSbomContent(raw: string): string {
  return createHash('sha256').update(raw).digest('hex')
}

export function parseCycloneDx(bom: CycloneDxBom): ParsedComponent[] {
  // Mapeia bom-ref -> componente para resolver grafo de dependências (diretas vs transitivas)
  const compByRef = new Map<string, z.infer<typeof componentSchema>>()
  for (const c of bom.components) {
    if (c['bom-ref']) compByRef.set(c['bom-ref'], c)
  }

  // Raízes do grafo: componente de metadata e componentes do tipo application (arquivos de lock/manifest)
  const rootRefs = new Set<string>()
  if (bom.metadata?.component?.['bom-ref']) {
    rootRefs.add(bom.metadata.component['bom-ref'])
  }
  for (const c of bom.components) {
    if (c['bom-ref'] && (c.type === 'application' || c.type === 'file')) {
      rootRefs.add(c['bom-ref'])
    }
  }

  // Constrói adjacência do grafo dependencies[]
  const childrenOf = new Map<string, string[]>()
  for (const dep of bom.dependencies) {
    childrenOf.set(dep.ref, dep.dependsOn ?? [])
  }

  // O Trivy representa o módulo principal do Go (go.mod) como library sem versão pendurada no
  // manifest; ele é a raiz real, senão todas as dependências viram transitivas dele.
  const pendingRoots = [...rootRefs]
  while (pendingRoots.length > 0) {
    const root = pendingRoots.pop()!
    for (const child of childrenOf.get(root) ?? []) {
      if (rootRefs.has(child) || compByRef.get(child)?.version) continue
      rootRefs.add(child)
      pendingRoots.push(child)
    }
  }

  // Descobre dependências diretas (filhas imediatas das raízes) e quem introduziu cada transitiva
  const directRefs = new Set<string>()
  const introducedByRef = new Map<string, string>()

  const queue: Array<{ ref: string; topDirectName: string }> = []
  for (const root of rootRefs) {
    for (const child of childrenOf.get(root) ?? []) {
      if (rootRefs.has(child)) continue
      directRefs.add(child)
      const childComp = compByRef.get(child)
      const label = childComp
        ? `${childComp.group ? `${childComp.group}/` : ''}${childComp.name}`
        : child
      queue.push({ ref: child, topDirectName: label })
    }
  }

  const visited = new Set<string>(directRefs)
  while (queue.length > 0) {
    const current = queue.shift()!
    for (const next of childrenOf.get(current.ref) ?? []) {
      if (visited.has(next) || rootRefs.has(next)) continue
      visited.add(next)
      introducedByRef.set(next, current.topDirectName)
      queue.push({ ref: next, topDirectName: current.topDirectName })
    }
  }

  const hasGraph = directRefs.size > 0
  const results = new Map<string, ParsedComponent>()

  for (const c of bom.components) {
    // Ignora componentes que representam o próprio app/manifest, mantendo bibliotecas/frameworks
    if (c.type && c.type !== 'library' && c.type !== 'framework') continue
    if (!c.purl) continue

    const parsed = parsePurl(c.purl)
    if (!parsed) continue

    const props = new Map<string, string>()
    for (const p of c.properties ?? []) {
      if (p.value !== undefined) props.set(p.name, p.value)
    }

    const isDev =
      c.scope === 'optional' ||
      c.scope === 'excluded' ||
      props.get('aquasecurity:trivy:Dev') === 'true' ||
      props.get('cdx:npm:package:development') === 'true'

    const manifestPath =
      props.get('aquasecurity:trivy:FilePath') ??
      props.get('syft:location:0:path') ??
      ''

    const bomRef = c['bom-ref']
    const isDirect = hasGraph ? (bomRef ? directRefs.has(bomRef) : false) : true
    const introducedBy =
      !isDirect && bomRef ? (introducedByRef.get(bomRef) ?? null) : null

    addParsedComponent(results, { ...parsed, isDirect, isDev, manifestPath, introducedBy })
  }

  return Array.from(results.values())
}

/** Deduplica por purl + manifest, usado pelos parsers de CycloneDX e do JSON do Trivy. */
export function addParsedComponent(results: Map<string, ParsedComponent>, comp: ParsedComponent) {
  const dedupKey = `${comp.purl}::${comp.manifestPath}`
  const existing = results.get(dedupKey)
  if (!existing) {
    results.set(dedupKey, comp)
    return
  }
  // Se aparecer em prod e dev no mesmo manifest, considera produção (conservador)
  existing.isDev = existing.isDev && comp.isDev
  existing.isDirect = existing.isDirect || comp.isDirect
  if (existing.isDirect) existing.introducedBy = null
}

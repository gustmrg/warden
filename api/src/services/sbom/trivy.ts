import { z } from 'zod'
import { addParsedComponent, parsePurl, type ParsedComponent } from './cyclonedx.js'

const trivyPackageSchema = z.object({
  ID: z.string().optional(),
  Name: z.string(),
  Version: z.string().optional(),
  Identifier: z.object({ PURL: z.string().optional() }).optional(),
  Dev: z.boolean().nullish(),
  Relationship: z.string().optional(),
  DependsOn: z.array(z.string()).nullish(),
})

// Relatório de `trivy fs --format json --list-all-pkgs`
export const trivyReportSchema = z.object({
  SchemaVersion: z.number(),
  ArtifactType: z.string().optional(),
  Results: z
    .array(
      z.object({
        Target: z.string(),
        Packages: z.array(trivyPackageSchema).nullish(),
      }),
    )
    .nullish(),
})

export type TrivyReport = z.infer<typeof trivyReportSchema>

export function parseTrivyReport(report: TrivyReport): ParsedComponent[] {
  const results = new Map<string, ParsedComponent>()

  for (const result of report.Results ?? []) {
    const packages = result.Packages ?? []
    const byId = new Map(packages.filter((p) => p.ID).map((p) => [p.ID!, p]))

    const hasRelationship = packages.some((p) => p.Relationship && p.Relationship !== 'unknown')

    // Atribui cada transitiva à primeira direta que a alcança pelo DependsOn
    const introducedById = new Map<string, string>()
    const queue: Array<{ id: string; topDirectName: string }> = packages
      .filter((p) => p.Relationship === 'direct' && p.ID)
      .map((p) => ({ id: p.ID!, topDirectName: p.Name }))
    const visited = new Set(queue.map((q) => q.id))
    while (queue.length > 0) {
      const current = queue.shift()!
      for (const next of byId.get(current.id)?.DependsOn ?? []) {
        if (visited.has(next)) continue
        visited.add(next)
        introducedById.set(next, current.topDirectName)
        queue.push({ id: next, topDirectName: current.topDirectName })
      }
    }

    for (const pkg of packages) {
      // "root"/"workspace" representam o próprio projeto (ex.: módulo principal do Go)
      if (pkg.Relationship === 'root' || pkg.Relationship === 'workspace') continue
      const purl = pkg.Identifier?.PURL
      if (!purl) continue
      const parsed = parsePurl(purl)
      if (!parsed) continue

      // Sem informação de relacionamento, trata tudo como direta (mesma regra do CycloneDX sem grafo)
      const isDirect = !hasRelationship || pkg.Relationship === 'direct'
      addParsedComponent(results, {
        ...parsed,
        isDirect,
        isDev: pkg.Dev === true,
        manifestPath: result.Target,
        introducedBy: !isDirect && pkg.ID ? (introducedById.get(pkg.ID) ?? null) : null,
      })
    }
  }

  return Array.from(results.values())
}

import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { and, eq, isNotNull } from 'drizzle-orm'
import { db } from '../db/index.js'
import { project } from '../db/schema.js'
import { env } from '../env.js'
import { parseInventory, storeInventory, type StoreInventoryResult } from './ingest.js'

const run = promisify(execFile)

const GITHUB_SHORTHAND = /^[\w.-]+\/[\w.-]+$/
const HTTPS_URL = /^https:\/\/[^\s/]+\/\S+$/

/** `owner/repo` vira URL do GitHub; URLs https são aceitas como estão. Qualquer outra coisa é rejeitada. */
export function resolveRepoUrl(repoRef: string | null | undefined): string | null {
  const ref = repoRef?.trim()
  if (!ref) return null
  if (GITHUB_SHORTHAND.test(ref)) return `https://github.com/${ref}`
  if (HTTPS_URL.test(ref)) return ref
  return null
}

// O Trivy usa GITHUB_TOKEN como senha para qualquer host; só repassa ao github.com para não vazar o token
function githubToken(url: string): string | undefined {
  return new URL(url).hostname === 'github.com' ? env.GITHUB_TOKEN : undefined
}

async function resolveHeadSha(url: string): Promise<string> {
  const token = githubToken(url)
  // Header via variáveis GIT_CONFIG_* (e não `-c`) para o token não aparecer no argv nem na mensagem de erro
  const authEnv = token
    ? {
        GIT_CONFIG_COUNT: '1',
        GIT_CONFIG_KEY_0: 'http.extraHeader',
        GIT_CONFIG_VALUE_0: `Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString('base64')}`,
      }
    : {}
  const { stdout } = await run('git', ['ls-remote', url, 'HEAD'], {
    timeout: 60_000,
    env: { ...process.env, ...authEnv, GIT_TERMINAL_PROMPT: '0' },
  })
  return stdout.split('\t')[0]?.trim() || 'unknown'
}

async function generateInventory(url: string): Promise<unknown> {
  const token = githubToken(url)
  const { GITHUB_TOKEN: _omit, ...baseEnv } = process.env
  const { stdout } = await run(
    'trivy',
    ['repo', '--quiet', '--scanners', '', '--include-dev-deps', '--list-all-pkgs', '--format', 'json', url],
    {
      timeout: 5 * 60_000,
      maxBuffer: 50 * 1024 * 1024,
      env: token ? { ...baseEnv, GITHUB_TOKEN: token } : baseEnv,
    },
  )
  return JSON.parse(stdout)
}

export type CollectResult =
  | { ok: true; projectId: string; commitSha: string; result: StoreInventoryResult }
  | { ok: false; projectId: string; error: string }

export async function collectProject(proj: typeof project.$inferSelect): Promise<CollectResult> {
  const url = resolveRepoUrl(proj.repoRef)
  if (!url) {
    return { ok: false, projectId: proj.id, error: 'Repositório não configurado ou inválido' }
  }

  try {
    const [commitSha, report] = await Promise.all([resolveHeadSha(url), generateInventory(url)])
    const inventory = parseInventory(report)
    if (!inventory.ok) return { ok: false, projectId: proj.id, error: inventory.error }

    const result = await storeInventory(proj, inventory.components, commitSha, inventory.format)
    return { ok: true, projectId: proj.id, commitSha, result }
  } catch (err) {
    const stderr = (err as { stderr?: string }).stderr?.trim()
    const message = stderr || (err instanceof Error ? err.message : String(err))
    return { ok: false, projectId: proj.id, error: message.slice(0, 500) }
  }
}

/** Coleta todos os projetos em modo pull, em sequência para não sobrecarregar o host. */
export async function collectPullProjects(): Promise<CollectResult[]> {
  const projects = await db
    .select()
    .from(project)
    .where(and(eq(project.collectionMode, 'pull'), isNotNull(project.repoRef)))

  const results: CollectResult[] = []
  for (const p of projects) {
    results.push(await collectProject(p))
  }
  return results
}

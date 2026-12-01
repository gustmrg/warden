import type { AgentPreset } from '@/types/domain'

export type ParsedArgs = { ok: true; args: string[] } | { ok: false; error: string }

// Splits a command line into arguments with POSIX-shell quoting rules (spaces and newlines
// separate arguments, single quotes are literal, double quotes allow \" and \\). It only
// tokenizes: nothing is ever run through a shell.
export function parseArgs(input: string): ParsedArgs {
  const args: string[] = []
  let current = ''
  let inToken = false
  let quote: '"' | "'" | null = null

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!
    if (quote === "'") {
      if (ch === "'") quote = null
      else current += ch
      continue
    }
    if (quote === '"') {
      if (ch === '"') quote = null
      else if (ch === '\\' && (input[i + 1] === '"' || input[i + 1] === '\\')) current += input[++i]
      else current += ch
      continue
    }
    if (/\s/.test(ch)) {
      if (inToken) args.push(current)
      current = ''
      inToken = false
      continue
    }
    inToken = true
    if (ch === "'" || ch === '"') quote = ch
    else if (ch === '\\' && i + 1 < input.length) current += input[++i]
    else current += ch
  }

  if (quote) return { ok: false, error: `Close the ${quote === '"' ? 'double' : 'single'} quote.` }
  if (inToken) args.push(current)
  return { ok: true, args }
}

const SAFE_ARG = /^[A-Za-z0-9_@%+=:,./-]+$/

export function quoteArg(arg: string): string {
  if (SAFE_ARG.test(arg)) return arg
  if (!arg.includes("'")) return `'${arg}'`
  return `"${arg.replace(/["\\]/g, (c) => `\\${c}`)}"`
}

export function formatArgs(args: string[]): string {
  return args.map(quoteArg).join(' ')
}

function hasCodexSandboxArg(args: string[]): boolean {
  return args.some(
    (a) => a === '-s' || a === '--sandbox' || a.startsWith('--sandbox=') || a === '--dangerously-bypass-approvals-and-sandbox',
  )
}

// Mirrors BuildAgentCommand in api/internal/worker/cli.go so the form can show the exact command.
export function buildAgentCommand(preset: AgentPreset, model: string, extraArgs: string[]): string[] {
  const modelArgs = model.trim() ? ['--model', model.trim()] : []
  switch (preset) {
    case 'claude':
      return ['-p', '--permission-mode', 'acceptEdits', ...modelArgs, ...extraArgs]
    case 'codex':
      return [
        'exec',
        ...(hasCodexSandboxArg(extraArgs) ? [] : ['--sandbox', 'workspace-write']),
        ...modelArgs,
        ...extraArgs,
        '-',
      ]
    case 'opencode':
      return ['run', ...modelArgs, ...extraArgs]
    case 'gemini':
      return ['-p', '', ...modelArgs, ...extraArgs]
    case 'custom':
      return [...modelArgs, ...extraArgs]
  }
}

import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { CheckIcon, CopyIcon, FolderPlusIcon, GitBranchIcon, KeyRoundIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Spinner } from '@/components/ui/spinner'
import { FilterSelect } from '@/components/filter-select'
import { Field, Mono, Note } from '@/components/page'
import { collectProjectApi, createProjectApi, fetchGitCredentialsApi, type CollectProjectResponse } from '@/lib/api'
import { copyToClipboard } from '@/lib/remediation'
import { useSession } from '@/providers/session'
import type { CollectMode, GitCredential } from '@/types/domain'

type CreatedProject =
  | { mode: 'push'; id: string; name: string; token: string }
  | { mode: 'pull'; id: string; name: string; repoRef: string }

const MODE_OPTIONS: { value: CollectMode; title: string; body: string }[] = [
  {
    value: 'push',
    title: 'Push from CI',
    body: 'Your pipeline sends the dependency list on every push. Warden never accesses your code.',
  },
  {
    value: 'pull',
    title: 'Pull from repository',
    body: 'Warden clones the repository on a schedule and reads the dependencies itself. Nothing to set up in CI.',
  },
]

const NO_CREDENTIAL = '__none__'

const apiMessage = (err: unknown, fallback: string) =>
  err instanceof Error ? err.message.replace(/^API error \(\d+\): /, '') : fallback

/** Passo 1 cria o projeto; passo 2 conecta a fonte do inventário (token para push, primeira coleta para pull). */
export function NewProjectDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const [created, setCreated] = useState<CreatedProject | null>(null)

  const handleOpenChange = (next: boolean) => {
    if (!next) setCreated(null)
    onOpenChange(next)
  }

  const close = () => handleOpenChange(false)

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-x-hidden overflow-y-auto sm:max-w-xl">
        {open &&
          (!created ? (
            <CreateStep onCreated={setCreated} onCancel={close} />
          ) : created.mode === 'push' ? (
            <PushStep project={created} onClose={close} />
          ) : (
            <PullStep project={created} onClose={close} />
          ))}
      </DialogContent>
    </Dialog>
  )
}

function StepHeader({ icon, step, title, description }: { icon: ReactNode; step: number; title: string; description: ReactNode }) {
  return (
    <DialogHeader className="flex-row items-start gap-3 pr-7">
      <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-brand-soft text-primary [&_svg]:size-5">
        {icon}
      </div>
      <div className="grid min-w-0 gap-1">
        <span className="text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">Step {step} of 2</span>
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription className="text-[12.5px] wrap-anywhere">{description}</DialogDescription>
      </div>
    </DialogHeader>
  )
}

function CreateStep({ onCreated, onCancel }: { onCreated: (p: CreatedProject) => void; onCancel: () => void }) {
  const { refresh } = useSession()
  const [name, setName] = useState('')
  const [mode, setMode] = useState<CollectMode>('push')
  const [repoRef, setRepoRef] = useState('')
  const [gitCredentialId, setGitCredentialId] = useState(NO_CREDENTIAL)
  const [gitCredentials, setGitCredentials] = useState<GitCredential[]>([])
  const [globalTokenConfigured, setGlobalTokenConfigured] = useState(false)
  const [errors, setErrors] = useState<{ name?: string; repoRef?: string }>({})
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (mode !== 'pull') return
    fetchGitCredentialsApi()
      .then((res) => {
        setGitCredentials(res.credentials)
        setGlobalTokenConfigured(res.globalTokenConfigured)
      })
      .catch(() => {
        // ignore if unavailable
      })
  }, [mode])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const trimmedName = name.trim()
    const trimmedRepo = repoRef.trim()
    const nextErrors = {
      name: trimmedName ? undefined : 'Enter a project name.',
      repoRef: mode === 'pull' && !trimmedRepo ? 'Pull mode needs the repository Warden should clone.' : undefined,
    }
    setErrors(nextErrors)
    if (nextErrors.name || nextErrors.repoRef) return

    setSubmitting(true)
    try {
      const res = await createProjectApi({
        name: trimmedName,
        repoRef: trimmedRepo || undefined,
        gitCredentialId: mode === 'pull' && gitCredentialId !== NO_CREDENTIAL ? gitCredentialId : undefined,
        collectionMode: mode,
      })
      const { id, name: createdName } = res.project
      onCreated(
        res.ingestToken
          ? { mode: 'push', id, name: createdName, token: res.ingestToken.token }
          : { mode: 'pull', id, name: createdName, repoRef: trimmedRepo },
      )
      await refresh()
    } catch (err) {
      // Em pull, um 400 do servidor quase sempre é o formato do repositório
      if (mode === 'pull' && err instanceof Error && err.message.startsWith('API error (400)')) {
        setErrors({ repoRef: apiMessage(err, '') })
      } else {
        toast.error(apiMessage(err, 'Failed to create project'))
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate className="grid min-w-0 grid-cols-1 gap-4">
      <StepHeader
        icon={<FolderPlusIcon />}
        step={1}
        title="Add a project"
        description="A project monitors the dependencies of one repository. Choose how Warden gets its dependency list."
      />

      <div className="min-w-0">
        <Field label="Project name" htmlFor="new-project-name">
          <Input
            id="new-project-name"
            autoFocus
            placeholder="e.g. my-api"
            value={name}
            onChange={(e) => setName(e.target.value)}
            aria-invalid={!!errors.name}
          />
          {errors.name && <p className="mt-1.25 text-[11.5px] text-danger-text">{errors.name}</p>}
        </Field>

        <Field label="How should Warden get the dependencies?">
          <RadioGroup
            value={mode}
            onValueChange={(v) => {
              setMode(v as CollectMode)
              setErrors((prev) => ({ ...prev, repoRef: undefined }))
            }}
            aria-label="Collection mode"
            className="grid-cols-2 gap-2 max-sm:grid-cols-1"
          >
            {MODE_OPTIONS.map((o) => (
              <label
                key={o.value}
                htmlFor={`mode-${o.value}`}
                className="flex min-w-0 cursor-pointer gap-2.5 rounded-lg border px-3 py-2.5 transition-colors hover:bg-hover has-data-checked:border-primary has-data-checked:bg-brand-soft"
              >
                <RadioGroupItem id={`mode-${o.value}`} value={o.value} className="mt-0.5 shrink-0" />
                <span className="grid min-w-0 gap-0.5">
                  <span className="text-[13px] font-semibold">{o.title}</span>
                  <span className="text-[12px] leading-snug text-muted-foreground">{o.body}</span>
                </span>
              </label>
            ))}
          </RadioGroup>
        </Field>

        <Field
          label={mode === 'pull' ? 'Repository' : 'Repository (optional)'}
          htmlFor="new-project-repo"
          className={mode === 'pull' && gitCredentials.length > 0 ? undefined : 'mb-0'}
        >
          <Input
            id="new-project-repo"
            placeholder="e.g. username/my-api"
            value={repoRef}
            onChange={(e) => setRepoRef(e.target.value)}
            aria-invalid={!!errors.repoRef}
          />
          {errors.repoRef ? (
            <p className="mt-1.25 text-[11.5px] text-danger-text">{errors.repoRef}</p>
          ) : (
            <p className="mt-1.25 text-[11.5px] text-muted-foreground">
              <Mono className="text-[11.5px]">owner/repo</Mono> on GitHub, or an <Mono className="text-[11.5px]">https://</Mono>{' '}
              clone URL.{' '}
              {mode === 'pull' ? 'Warden clones its default branch.' : 'Used to open issues in the right repository.'}
            </p>
          )}
        </Field>

        {mode === 'pull' && gitCredentials.length > 0 && (
          <Field label="GitHub credential (optional)" htmlFor="new-project-git-cred" className="mb-0">
            <FilterSelect
              id="new-project-git-cred"
              label="GitHub credential"
              className="w-full"
              value={gitCredentialId}
              onChange={setGitCredentialId}
              options={[
                [
                  NO_CREDENTIAL,
                  globalTokenConfigured
                    ? 'Server default (GITHUB_TOKEN)'
                    : 'None (public repo or server default)',
                ],
                ...gitCredentials.map((c): [string, string] => [c.id, `${c.name} (${c.tokenHint})`]),
              ]}
            />
          </Field>
        )}
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onCancel} disabled={submitting}>
          Cancel
        </Button>
        <Button type="submit" disabled={submitting}>
          {submitting && <Spinner data-icon="inline-start" />}
          {submitting ? 'Creating...' : 'Create project'}
        </Button>
      </DialogFooter>
    </form>
  )
}

function PushStep({ project, onClose }: { project: Extract<CreatedProject, { mode: 'push' }>; onClose: () => void }) {
  const navigate = useNavigate()
  const [copied, setCopied] = useState(false)
  const [copiedUrl, setCopiedUrl] = useState(false)
  const [copiedCommand, setCopiedCommand] = useState(false)
  const onTailnet = window.location.hostname.endsWith('.ts.net')
  const wardenUrl = window.location.origin

  const localCommand = `docker run --rm -v "$PWD":/src:ro aquasec/trivy:0.58.1 fs \\
  --quiet --scanners "" --include-dev-deps --list-all-pkgs \\
  --format json /src > inventory.json
curl -fsS -X POST ${window.location.origin}/api/v1/ingest \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer ${project.token}" \\
  -H "X-Commit: $(git rev-parse HEAD)" \\
  --data-binary @inventory.json`

  const copyToken = async () => {
    await copyToClipboard(project.token)
    setCopied(true)
    toast.success('Token copied')
  }

  const copyCommand = async () => {
    await copyToClipboard(localCommand)
    setCopiedCommand(true)
    toast.success('Command copied')
    window.setTimeout(() => setCopiedCommand(false), 2000)
  }

  const openSettings = () => {
    onClose()
    navigate(`/projects/${project.id}/settings`)
  }

  return (
    <div className="grid min-w-0 grid-cols-1 gap-4">
      <StepHeader
        icon={<KeyRoundIcon />}
        step={2}
        title={`Connect ${project.name}`}
        description={
          <>
            Your CI lists the repository's dependencies and sends them to Warden, using this <b>project token</b> to prove
            the upload belongs to {project.name}.
          </>
        }
      />

      <div className="min-w-0">
        <div className="mb-1.25 text-xs font-medium text-muted-foreground">Project token</div>
        <div className="flex items-center gap-2 rounded-md border bg-code py-1.5 pr-1.5 pl-3">
          <Mono className="min-w-0 flex-1 font-semibold break-all select-all">{project.token}</Mono>
          <Button type="button" variant="outline" size="sm" onClick={() => void copyToken()}>
            {copied ? <CheckIcon data-icon="inline-start" /> : <CopyIcon data-icon="inline-start" />}
            {copied ? 'Copied' : 'Copy'}
          </Button>
        </div>
        <p className="mt-1.25 text-[11.5px] text-warn-text">
          Copy it now: it won't be shown again. You can always generate a new one in the project's settings.
        </p>
      </div>

      <ol className="m-0 grid list-decimal gap-1.5 pl-4.5 text-[13px] text-text-secondary">
        <li>
          In your repository on GitHub (Settings → Secrets and variables → Actions), add <Mono>WARDEN_TOKEN</Mono> with
          the token above and <Mono>WARDEN_URL</Mono> with{' '}
          <Mono className="break-all">{wardenUrl}</Mono>{' '}
          <button
            type="button"
            onClick={async () => {
              await copyToClipboard(wardenUrl)
              setCopiedUrl(true)
              toast.success('Warden URL copied')
              window.setTimeout(() => setCopiedUrl(false), 2000)
            }}
            className="inline-flex items-center gap-0.5 font-medium text-primary hover:underline"
          >
            ({copiedUrl ? 'copied' : 'copy'})
          </button>
          .
        </li>
        {onTailnet && (
          <li>
            Since Warden runs on a private tailnet, also add <Mono>TS_OAUTH_CLIENT_ID</Mono> and{' '}
            <Mono>TS_OAUTH_SECRET</Mono> (Tailscale OAuth client restricted to <Mono>tag:warden-ci</Mono>).
          </li>
        )}
        <li>Add the Warden workflow to the repository. It's ready to copy in the project's settings.</li>
        <li>Push to main. Vulnerabilities show up a few seconds after the first inventory arrives.</li>
      </ol>

      <details className="min-w-0 rounded-md border px-3 py-2 text-[12.5px]">
        <summary className="cursor-pointer font-medium text-primary select-none">Try it from your machine first</summary>
        <div className="mt-2 mb-1.5 flex items-center justify-between gap-2">
          <p className="text-muted-foreground">Run this inside your local copy of the repository:</p>
          <Button type="button" variant="outline" size="sm" onClick={() => void copyCommand()}>
            {copiedCommand ? <CheckIcon data-icon="inline-start" /> : <CopyIcon data-icon="inline-start" />}
            {copiedCommand ? 'Copied' : 'Copy'}
          </Button>
        </div>
        <pre className="overflow-x-auto rounded-md border bg-code px-3 py-2.5 font-mono text-[11.5px] leading-normal">
          {localCommand}
        </pre>
      </details>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose}>
          Done
        </Button>
        <Button type="button" onClick={openSettings}>
          Open project settings
        </Button>
      </DialogFooter>
    </div>
  )
}

function PullStep({ project, onClose }: { project: Extract<CreatedProject, { mode: 'pull' }>; onClose: () => void }) {
  const navigate = useNavigate()
  const { refresh } = useSession()
  const [collecting, setCollecting] = useState(false)
  const [result, setResult] = useState<CollectProjectResponse | null>(null)
  const [error, setError] = useState<string | null>(null)

  const collect = async () => {
    setCollecting(true)
    setError(null)
    try {
      const res = await collectProjectApi(project.id)
      setResult(res)
      await refresh()
    } catch (err) {
      setError(apiMessage(err, 'Collection failed'))
      await refresh()
    } finally {
      setCollecting(false)
    }
  }

  const openProject = () => {
    onClose()
    navigate(`/projects/${project.id}`)
  }

  return (
    <div className="grid min-w-0 grid-cols-1 gap-4">
      <StepHeader
        icon={<GitBranchIcon />}
        step={2}
        title={`Collect ${project.name}`}
        description={
          <>
            On every scheduled cycle, Warden clones <Mono className="text-[12px]">{project.repoRef}</Mono> (default branch),
            lists its dependencies and discards the clone. Run the first collection now to see results right away.
          </>
        }
      />

      <p className="text-[12px] text-muted-foreground">
        Private GitHub repositories need a reusable GitHub credential in <b>Integrations → Git credentials</b> or a global{' '}
        <Mono className="text-[12px]">GITHUB_TOKEN</Mono> on the Warden server. Repositories on other hosts must be
        public.
      </p>

      {result && (
        <Note tone="ok" className="mb-0">
          {result.deduplicated
            ? `Collected ${result.commitSha.slice(0, 7)}. Inventory unchanged.`
            : `Collected ${result.commitSha.slice(0, 7)}: ${result.componentsCount} components, ${result.evaluation.findingsOpened} vulnerabilities found.`}
        </Note>
      )}
      {error && (
        <Note tone="warn" className="mb-0">
          <b>Collection failed:</b> {error}
        </Note>
      )}

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose}>
          Done
        </Button>
        {result ? (
          <Button type="button" onClick={openProject}>
            Open project
          </Button>
        ) : (
          <Button type="button" onClick={() => void collect()} disabled={collecting}>
            {collecting && <Spinner data-icon="inline-start" />}
            {collecting ? 'Collecting (may take a minute)...' : error ? 'Try again' : 'Collect now'}
          </Button>
        )}
      </DialogFooter>
    </div>
  )
}

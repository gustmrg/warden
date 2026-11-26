import { useEffect, useState, type FormEvent } from 'react'
import { Navigate, useLocation, useSearchParams } from 'react-router'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { WardenLogo } from '@/components/layout/warden-logo'
import { devLoginApi, fetchAuthProvidersApi } from '@/lib/api'
import { useAuth } from '@/providers/session'

export interface LoginRedirectState {
  from?: string
}

const ERROR_MESSAGES: Record<string, string> = {
  access_denied: 'Your Google account is not authorized to access this Warden workspace. Ask an administrator for an invite.',
  email_not_verified: 'Your Google account email must be verified before signing in.',
  oauth_cancelled: 'Google sign-in was cancelled.',
  invalid_state: 'Sign-in session expired. Please try again.',
  sso_not_configured: 'Google SSO is not configured on the server yet.',
  oidc_error: 'Could not complete authentication with Google. Please try again.',
  login_failed: 'Failed to create session. Please try again.',
}

export function LoginPage() {
  const { user, authLoading } = useAuth()
  const location = useLocation()
  const [params] = useSearchParams()
  const from = (location.state as LoginRedirectState | null)?.from ?? '/vulnerabilities'
  const errorCode = params.get('error')
  const [googleEnabled, setGoogleEnabled] = useState<boolean | null>(null)
  const [devEnabled, setDevEnabled] = useState(false)
  const [devEmail, setDevEmail] = useState('')
  const [devError, setDevError] = useState<string | null>(null)
  const [devSubmitting, setDevSubmitting] = useState(false)

  useEffect(() => {
    fetchAuthProvidersApi()
      .then((res) => {
        setGoogleEnabled(res.google)
        setDevEnabled(res.dev)
      })
      .catch(() => setGoogleEnabled(false))
  }, [])

  if (authLoading) {
    return (
      <div className="flex min-h-full items-center justify-center p-4 text-muted-foreground">
        <Spinner className="size-5" />
      </div>
    )
  }

  if (user) return <Navigate to={from} replace />

  const startGoogleLogin = () => {
    window.location.href = `/api/v1/auth/google/start?next=${encodeURIComponent(from)}`
  }

  const submitDevLogin = async (e: FormEvent) => {
    e.preventDefault()
    setDevSubmitting(true)
    setDevError(null)
    try {
      await devLoginApi(devEmail)
      // Full reload, like the Google redirect, so the session provider loads the new user
      window.location.assign(from)
    } catch (err) {
      setDevError(err instanceof Error ? err.message.replace(/^API error \(\d+\): /, '') : 'Sign-in failed')
      setDevSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-full items-center justify-center p-4">
      <Card className="w-full max-w-sm gap-5 px-6 py-6">
        <div className="flex flex-col items-center gap-2 text-center">
          <WardenLogo className="size-10" />
          <h1 className="text-xl font-bold tracking-tight">Sign in to Warden</h1>
          <p className="text-[13px] text-muted-foreground">
            Use your corporate Google account to access dependency monitoring and triage.
          </p>
        </div>

        {errorCode && (
          <div className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-[12.5px] text-destructive">
            {ERROR_MESSAGES[errorCode] ?? 'Authentication failed. Please try again.'}
          </div>
        )}

        <div className="flex flex-col gap-3">
          <Button
            type="button"
            size="lg"
            className="w-full gap-2.5"
            disabled={googleEnabled === null || !googleEnabled}
            onClick={startGoogleLogin}
          >
            <GoogleIcon />
            <span>{googleEnabled === null ? 'Checking SSO…' : 'Continue with Google'}</span>
          </Button>

          {googleEnabled === false && !devEnabled && (
            <p className="text-center text-xs text-muted-foreground">
              Configure <code className="font-mono">GOOGLE_CLIENT_ID</code> and{' '}
              <code className="font-mono">GOOGLE_CLIENT_SECRET</code> in the API environment to enable Google SSO.
            </p>
          )}
        </div>

        {devEnabled && (
          <form onSubmit={submitDevLogin} className="flex flex-col gap-2.5 border-t pt-5">
            <div className="flex flex-col gap-1">
              <label htmlFor="dev-email" className="text-[13px] font-semibold">
                Dev login
              </label>
              <p className="text-xs text-muted-foreground">
                Sign in with just an email. The first account becomes admin; others must be invited under{' '}
                <strong>Members</strong>.
              </p>
            </div>
            <Input
              id="dev-email"
              type="email"
              required
              autoComplete="email"
              placeholder="you@example.com"
              value={devEmail}
              onChange={(e) => setDevEmail(e.target.value)}
            />
            {devError && <p className="text-xs text-destructive">{devError}</p>}
            <Button type="submit" variant="outline" disabled={devSubmitting}>
              {devSubmitting ? 'Signing in…' : 'Sign in with email'}
            </Button>
          </form>
        )}
      </Card>
    </div>
  )
}

function GoogleIcon() {
  return (
    <svg className="size-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="currentColor"
        d="M21.35 11.1h-9.18v2.98h5.27c-.23 1.48-1.69 4.34-5.27 4.34-3.17 0-5.76-2.62-5.76-5.86s2.59-5.86 5.76-5.86c1.81 0 3.02.77 3.71 1.43l2.53-2.44C16.79 4.18 14.68 3.25 12.17 3.25 7.22 3.25 3.2 7.27 3.2 12.22s4.02 8.97 8.97 8.97c5.18 0 8.61-3.64 8.61-8.77 0-.59-.06-1.04-.14-1.32Z"
      />
    </svg>
  )
}

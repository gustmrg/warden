import { useState, type FormEvent } from 'react'
import { z } from 'zod'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Field, PaddedCard } from '@/components/page'
import { TODAY_ISO, addDays, formatDate } from '@/lib/dates'
import { STATUS_LABEL, maxAcceptDays } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Finding } from '@/types/domain'

const why = z.string().trim().min(5, 'Justification must be at least 5 characters.')

function acceptedSchema(maxDate: string) {
  return z.object({
    status: z.literal('accepted'),
    why,
    expires: z.iso
      .date('Enter a valid date.')
      .refine((d) => d > TODAY_ISO, 'Expiration date must be in the future.')
      .refine((d) => d <= maxDate, `Policy allows at most up to ${formatDate(maxDate)}.`),
  })
}

const naSchema = z.object({ status: z.literal('na'), why })

interface DecisionFormProps {
  finding: Finding
  status: 'accepted' | 'na'
  onDone: () => void
}

export function DecisionForm({ finding, status, onDone }: DecisionFormProps) {
  const { decide } = useSession()
  const maxDays = maxAcceptDays(finding)
  const maxDate = addDays(TODAY_ISO, maxDays)
  const [form, setForm] = useState({ why: '', expires: maxDate })
  const [errors, setErrors] = useState<{ why?: string; expires?: string }>({})
  const [submitting, setSubmitting] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const result =
      status === 'accepted'
        ? acceptedSchema(maxDate).safeParse({ status, ...form })
        : naSchema.safeParse({ status, why: form.why })

    if (!result.success) {
      const messageFor = (field: string) => result.error.issues.find((i) => i.path[0] === field)?.message
      setErrors({ why: messageFor('why'), expires: messageFor('expires') })
      return
    }
    setSubmitting(true)
    try {
      await decide(finding.id, result.data)
      toast.success('Decision recorded in the audit trail')
      onDone()
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <PaddedCard className="mt-3.5">
      <form onSubmit={submit} noValidate>
        <div className={status === 'accepted' ? 'grid grid-cols-[1fr_220px] gap-3 max-md:grid-cols-1' : undefined}>
          <Field label={`Justification to mark as "${STATUS_LABEL[status]}" (required)`} htmlFor="why">
            <Textarea
              id="why"
              autoFocus
              placeholder="Explain technical context or mitigating controls..."
              value={form.why}
              onChange={(e) => setForm((f) => ({ ...f, why: e.target.value }))}
              aria-invalid={!!errors.why}
              className="min-h-19"
            />
            {errors.why && <p className="mt-1.25 text-[11.5px] text-danger-text">{errors.why}</p>}
          </Field>
          {status === 'accepted' && (
            <Field label={`Expires on (max ${maxDays}d per policy)`} htmlFor="expires">
              <Input
                id="expires"
                type="date"
                min={addDays(TODAY_ISO, 1)}
                max={maxDate}
                value={form.expires}
                onChange={(e) => setForm((f) => ({ ...f, expires: e.target.value }))}
                aria-invalid={!!errors.expires}
              />
              <p className={`mt-1.25 text-[11.5px] ${errors.expires ? 'text-danger-text' : 'text-muted-foreground'}`}>
                {errors.expires ?? 'Advance warning sent 7 days before expiration.'}
              </p>
            </Field>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" size="lg" disabled={submitting}>
            {submitting && <Spinner data-icon="inline-start" />}
            {submitting ? 'Saving...' : 'Confirm'}
          </Button>
          <Button type="button" variant="outline" size="lg" disabled={submitting} onClick={onDone}>
            Cancel
          </Button>
        </div>
      </form>
    </PaddedCard>
  )
}

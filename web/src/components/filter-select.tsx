import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'

/** Valor usado para "todos": o Select do Radix não aceita string vazia como valor de item. */
export const ALL = 'all'

interface FilterSelectProps {
  value: string
  onChange: (value: string) => void
  options: [value: string, label: string, disabled?: boolean][]
  label: string
  className?: string
  id?: string
}

export function FilterSelect({ value, onChange, options, label, className, id }: FilterSelectProps) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger id={id} aria-label={label} className={className}>
        <SelectValue />
      </SelectTrigger>
      {/* popper abre o menu abaixo do trigger; o padrão (item-aligned) imita o popup nativo do macOS */}
      <SelectContent position="popper" align="start">
        {options.map(([v, l, disabled]) => (
          <SelectItem key={v} value={v} disabled={disabled}>
            {l}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

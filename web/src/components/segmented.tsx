import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'

/** Controle segmentado de escolha única (sempre com um valor selecionado). */
export function Segmented({ value, onChange, options }: { value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <ToggleGroup
      type="single"
      value={value}
      // Radix emite "" ao clicar no item já selecionado; o segmentado nunca fica vazio
      onValueChange={v => v && onChange(v)}
      spacing={0.5}
      className="flex-wrap rounded-md border bg-subtle p-0.5"
    >
      {options.map(([v, label]) => (
        <ToggleGroupItem
          key={v}
          value={v}
          className="h-auto rounded-[5px] px-2.75 py-1.25 text-[12.5px] text-muted-foreground data-[state=on]:bg-primary data-[state=on]:text-primary-foreground hover:data-[state=on]:bg-primary"
        >
          {label}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  )
}

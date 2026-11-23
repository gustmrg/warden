import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { cn } from '@/lib/utils'

/**
 * Renderiza Markdown de avisos de segurança (OSV / GHSA) com segurança (HTML bruto escapado)
 * e tipografia compacta alinhada ao painel.
 */
export function Markdown({ content, className }: { content: string; className?: string }) {
  return (
    <div
      className={cn(
        'space-y-2.5 text-[13.5px] leading-relaxed text-foreground',
        '[&_h1]:mt-3 [&_h1]:text-base [&_h1]:font-bold [&_h1]:first:mt-0',
        '[&_h2]:mt-3 [&_h2]:text-[14.5px] [&_h2]:font-semibold [&_h2]:first:mt-0',
        '[&_h3]:mt-2.5 [&_h3]:text-[13.5px] [&_h3]:font-semibold [&_h3]:first:mt-0',
        '[&_p]:m-0',
        '[&_ul]:my-1.5 [&_ul]:list-disc [&_ul]:space-y-1 [&_ul]:pl-5',
        '[&_ol]:my-1.5 [&_ol]:list-decimal [&_ol]:space-y-1 [&_ol]:pl-5',
        '[&_li]:leading-relaxed',
        '[&_a]:text-primary [&_a]:underline [&_a]:underline-offset-2',
        '[&_blockquote]:border-l-2 [&_blockquote]:border-border-strong [&_blockquote]:pl-3 [&_blockquote]:text-muted-foreground',
        '[&_code]:rounded [&_code]:bg-code [&_code]:px-1 [&_code]:py-0.5 [&_code]:font-mono [&_code]:text-[12px]',
        '[&_pre]:overflow-x-auto [&_pre]:rounded-md [&_pre]:border [&_pre]:bg-code [&_pre]:p-3 [&_pre]:text-[12px] [&_pre]:leading-normal',
        '[&_pre_code]:bg-transparent [&_pre_code]:p-0',
        '[&_table]:w-full [&_table]:border-collapse [&_table]:text-xs',
        '[&_th]:border [&_th]:bg-subtle [&_th]:px-2.5 [&_th]:py-1.5 [&_th]:text-left [&_th]:font-semibold',
        '[&_td]:border [&_td]:px-2.5 [&_td]:py-1.5',
        '[&_hr]:my-3 [&_hr]:border-border',
        className,
      )}
    >
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          a: ({ href, children }) => (
            <a href={href} target="_blank" rel="noopener noreferrer">
              {children}
            </a>
          ),
        }}
      >
        {content}
      </ReactMarkdown>
    </div>
  )
}

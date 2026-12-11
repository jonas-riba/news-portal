import { Download } from 'lucide-react'
import { Button } from '@/components/ui/button'

/** Downloads the list with the current filters as CSV (opens in Excel). */
export function ExportButton({ path, query }: { path: string; query: URLSearchParams }) {
  const q = new URLSearchParams(query)
  q.delete('page')
  q.delete('page_size')
  return (
    <Button variant="outline" size="sm" asChild>
      <a href={`${path}?${q.toString()}`} download title="Download the filtered list as CSV (Excel)">
        <Download /> Export
      </a>
    </Button>
  )
}

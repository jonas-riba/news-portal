import { Construction } from 'lucide-react'
import { EmptyState, PageHeader } from '@/components/common'

/** Honest placeholder for sections whose milestone has not been implemented yet. */
export function PlannedPage({ title, milestone, children }: { title: string; milestone: string; children: string }) {
  return (
    <>
      <PageHeader title={title} />
      <EmptyState title={`Not available yet — planned for milestone ${milestone}`} icon={<Construction className="size-8" />}>
        {children}
      </EmptyState>
    </>
  )
}

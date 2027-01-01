import { rich } from '@/rich'
import { tr } from '@/lang'
import { label, type PageName } from '@/address'
import { PageHeader } from '@/parts/PageHeader'
import { NoRows } from '@/parts/ui/table'

/** A page that would also tell about the hosts of others. */
export const NotForRole = ({ page }: { page: PageName }) => (
  <>
    <PageHeader title={label(page)} about={tr('This page is not for your role.')} />
    <NoRows>{tr('You see only the hosts of your teams. This page is about all hosts, so your role does not have it. Ask an administrator if you need it.')}</NoRows>
  </>
)
/** The same for a part of a page. */
export const PartNotForRole = ({ what }: { what: string }) => <p data-slot="not-for-role" className="py-2 text-[13px] text-muted">{rich('{what} not shown to your role, because they can tell about hosts of other teams.', { what })}</p>

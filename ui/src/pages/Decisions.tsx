import { CheckCheck, Download, FileUp, Plus, Server } from 'lucide-react'
import { exportUrl } from '@/api'
import { linkTo, type PageName, type Params } from '@/address'
import { canEdit, stateName } from '@/decisions'
import { ask, report } from '@/messages'
import { useShown } from '@/navigation'
import { filterInPlace, useKnown } from '@/filters'
import { dialog } from '@/panels'
import { FilterSelect } from '@/parts/lists'
import { ListPage, useList } from '@/parts/ListPage'
import { Button, LinkButton } from '@/parts/ui/button'
import { Menu, MenuItem } from '@/parts/ui/menu'
import { useData } from '@/queries'
import { manyOf } from '@/scanners'
import type { DecisionRow, Summary } from '@/types'
import { num, plural } from '@/words'
import { nothingOwned } from './vulnerabilities/RiskFilters'
import { approve } from './decisions/approve'
import { DecisionTable } from './decisions/DecisionTable'
import { DecisionTabs } from './decisions/DecisionTabs'
import { canApproveHere, whyNoneToApprove, whyNoReview, whyNotAll } from '@/parts/whyOff'

const kinds = { Rules: 'rules', Expiring: 'expiring', Approvals: 'approvals', Mine: 'my-teams', Exceptions: 'active' } as const
type DecisionPage = keyof typeof kinds
const isOne = (page: PageName): page is DecisionPage => page in kinds

const none: Record<DecisionPage, string> = {
  Exceptions: 'No decisions yet. Decisions saved from a CVE or a host page appear here.',
  Rules: 'No rules yet. Open a CVE and choose Create rule to cover matching hosts now and later.',
  Mine: 'Your teams own no active decisions.',
  Expiring: 'No decision ends within this window.',
  Approvals: 'Nothing is awaiting approval.',
}
/** The menu and the tabs open the last two lists narrowed to what their number counts. */
function nothing(page: DecisionPage, { approvable, work, covers }: Params, edit: boolean) {
  if (covers) return 'Every decision here covers something.'
  if (page === 'Rules' && !edit) return 'No rules yet. An analyst makes them from a CVE.'
  if (page === 'Approvals' && approvable) return 'Nothing is awaiting your approval.'
  if (page === 'Mine' && work) return work === 'overdue' ? 'No decision of your teams has past-due findings.' : 'Your teams have no open work.'
  return none[page]
}
function about(page: DecisionPage, { user, approval }: Summary) {
  switch (page) {
    case 'Rules':
      return 'Standing decisions that also apply to future matching hosts.'
    case 'Mine':
      if (user.groupsOverage) return 'Your account is in too many groups for the sign-in token, so your teams are unknown. Ask for the app to send only groups assigned to it.'
      return user.groups?.length ? 'Active decisions owned by your teams, those with past-due findings first.' : 'You are not in an owner team. An administrator sets the owner teams and who belongs to them.'
    case 'Approvals':
      return `Decisions that close findings without a fix need a second person${approval === 'admin' ? ', who is an administrator' : ''}. Until then they are not in force: the findings stay awaiting review and their deadlines keep running.`
    case 'Expiring':
      return 'Decisions that end soon. When one ends, its hosts return to review unless another decision covers them.'
    case 'Exceptions':
      return 'Decisions in force for a fixed set of hosts. Rules, which also cover future hosts, have their own tab.'
  }
}
async function approveAll(rows: DecisionRow[]) {
  const items = rows.filter(canApproveHere)
  if (await ask({ title: `Approve ${plural(items.length, 'decision')}?`, text: `${items.slice(0, 10).map((e) => `${e.cve}: ${stateName(e.state)}`).join('; ')}${items.length > 10 ? ` and ${num(items.length - 10)} more` : ''}.${rows.length > items.length ? ` ${plural(rows.length - items.length, 'other row')} here ${rows.length - items.length === 1 ? 'is' : 'are'} left out: you cannot approve ${rows.length - items.length === 1 ? 'it' : 'them'} from this list.` : ''}`, ok: 'Approve' })) await approve(items)
}

/** Current decisions, rules, what ends soon, what waits for approval, and the decisions of the own teams. */
export function Decisions() {
  const data = useData()
  const shown = useShown()
  const page = isOne(shown.page) ? shown.page : 'Exceptions'
  const list = useList(kinds[page])
  const noneToApprove = whyNoneToApprove(data, list.items)
  const notVex = whyNotAll(data) ?? (data.demo ? 'This is off in the demo' : undefined)
  // What waits is not in force, and the audit log is about everything that ever was.
  const byCover = page !== 'Approvals' && !shown.params.history
  useKnown('covers', byCover ? ['nothing'] : [])
  return (
    <ListPage
      title="Decisions"
      about={shown.params.history ? 'Everything that was ever saved, also what is over: decisions, changes, approvals, rejections and revocations, the newest first.' : shown.params.covers ? 'Decisions in force that cover no finding now, and why. None of them goes by itself: revoke what is no longer needed. If a finding comes back, its decision can count again.' : about(page, data)}
      hint="Search CVE, host, owner or note"
      list={list}
      none={nothing(page, shown.params, canEdit(data))}
      loose={['approvable', 'work', 'covers']}
      above={<DecisionTabs page={page} />}
      actions={
        <>
          {page === 'Exceptions' && <MoreExports />}
          {page === 'Mine' && (
            <LinkButton href="/vulnerabilities?state=needs-review&mine=yes" why={data.myHosts ? undefined : nothingOwned}>
              <Server />
              Findings on our {manyOf(data.kinds)}
            </LinkButton>
          )}
          {page === 'Approvals' && (
            <Button variant="primary" data-action="approveall" disabled={!!noneToApprove} title={noneToApprove} onClick={() => void approveAll(list.items).catch(report)}>
              <CheckCheck />
              Approve all shown
            </Button>
          )}
          {page === 'Exceptions' && (
            <Button data-action="vex" disabled={!!notVex} title={notVex} onClick={() => dialog.set({ kind: 'vex' })}>
              <FileUp />
              Read a VEX file
            </Button>
          )}
          {(page === 'Rules' || page === 'Exceptions') && (
            <LinkButton variant="primary" data-action="all" href={linkTo('Vulnerabilities')} why={page === 'Rules' ? whyNotAll(data) : whyNoReview(data)}>
              <Plus />
              {page === 'Rules' ? 'Select CVE for rule' : 'Review a CVE'}
            </LinkButton>
          )}
        </>
      }
      filters={
        <>
          {page !== 'Approvals' && <FilterSelect name="covers" label="What they cover" first="Whatever they cover" options={byCover ? [['nothing', 'No longer covers anything']] : []} unusable={!byCover && 'Only for the decisions in force'} inPlace />}
          {page === 'Exceptions' && <FilterSelect name="history" label="Decisions shown" first="Current only" options={[['yes', 'Full audit log']]} inPlace />}
          {page === 'Approvals' && <FilterSelect name="approvable" label="Awaiting approval" first="All awaiting approval" options={[['yes', 'You can approve']]} inPlace />}
          {page === 'Mine' && (
            <FilterSelect
              name="work"
              label="Decision"
              first="All decisions"
              options={[
                ['open', 'Open work only'],
                ['overdue', 'With past-due findings'],
              ]}
              inPlace
            />
          )}
          {page === 'Mine' && (
            <Button data-action="allmine" disabled={!shown.params.work} title={shown.params.work ? undefined : 'All decisions of your teams are shown'} onClick={() => filterInPlace({ work: undefined })}>
              Show all decisions of my teams
            </Button>
          )}
          {page === 'Expiring' && (
            <FilterSelect
              name="days"
              label="Window"
              options={[
                ['7', 'Within 7 days'],
                ['', 'Within 14 days'],
                ['30', 'Within 30 days'],
                ['90', 'Within 90 days'],
              ]}
              inPlace
            />
          )}
        </>
      }
    >
      <DecisionTable rows={list.items} page={page} />
    </ListPage>
  )
}

const files = [
  { file: 'audit-trail.xlsx', name: 'Full audit trail (Excel)', about: 'The same as the CSV file, for Excel' },
  { file: 'audit-trail.csv', name: 'Full audit trail (CSV)', about: 'Every decision, edit and revocation, and who brought the reports that changed findings, with times in UTC' },
  { file: 'csaf.json', name: 'VEX, CSAF (JSON)', about: 'Decisions in force, for other tools' },
  { file: 'cyclonedx.json', name: 'VEX, CycloneDX (JSON)', about: 'Decisions in force, for other tools' },
  { file: 'openvex.json', name: 'VEX, OpenVEX (JSON)', about: 'Decisions in force, for other tools' },
]
/** The audit trail and the VEX documents, next to the CSV of the list. */
const MoreExports = () => {
  const { user, settingsSaves = 0 } = useData()
  const without = user.admin ? '' : `. Without ${plural(settingsSaves, 'change')} of the settings and those of accounts, which only administrators get`
  return (
    <Menu
      button={
        <Button>
          <Download />
          More exports
        </Button>
      }
    >
      {files.map((f) => {
        const trail = f.file.startsWith('audit-trail')
        const off = trail && !!user.teamReader
        const text = (
          <span>
            {f.name}
            <small className="block text-xs text-muted">{off ? 'Not for your role, because it is also about hosts of other teams' : <>{f.about}{trail && without}</>}</small>
          </span>
        )
        return (
          <MenuItem key={f.file} disabled={off}>
            {off ? <button type="button">{text}</button> : <a download href={exportUrl(f.file)}>{text}</a>}
          </MenuItem>
        )
      })}
    </Menu>
  )
}

// What the server answers. The same words as in its code: a finding is one CVE on one host.
// The server leaves empty fields out, or sends null for them: both are "nothing" here.

export type Level = 'unknown' | 'low' | 'medium' | 'high' | 'critical'
/** How bad a finding is, or the worst of several. */
export interface Rated {
  severity: Level
  /** Null when there is no score. */
  cvss: number | null
  /** The custom rating, where somebody rated it higher than the scanner. The deadline follows it. */
  rated?: Level
}
/** A day as 2027-01-31. */
export type Day = string
/** A moment as an ISO date and time. */
export type Moment = string

export interface User {
  name: string
  actor: string
  username?: string
  edit: boolean
  admin: boolean
  local?: boolean
  mustChange?: boolean
  groups?: string[]
  groupsOverage?: boolean
  /** Sees only the hosts of the own teams, as if there were no others. */
  teamReader?: boolean
  /** With teamReader: decides on these hosts, by name, and on no others. */
  teamDecides?: boolean
}
export interface Team {
  id: string
  name: string
}
/** Which rule gives which hosts to a team. */
export interface TeamCheck {
  teams: (Team & { hosts: number })[]
  rules: { match: string; team: string; /** Empty when the team is gone. */ name: string; hosts: number; first: string[]; /** Hosts that a rule before it decides for. */ also: number; /** Of the hosts, those that only reports know. */ reported: number }[]
  without: number
  first: string[]
  /** The latest hosts that changed their team although nobody changed a rule. */
  moved: { at: Moment; host: string; by: string; note: string }[]
}
export interface Epss {
  score: number
  percentile: number
}
export interface Sla {
  days: Record<Level, number>
  kev: number
  criticalShare: number
  /** Which lists say what is known to be exploited. Missing for that of CISA alone. */
  exploitedLists?: 'eu' | 'both'
}
/** Why the last read of Wazuh failed. Only administrators learn all of it. */
export interface WazuhTrouble {
  text: string
  do?: string
  at: Moment
  next?: Moment
  since: Moment
  times: number
}
export interface SyncState {
  /** Nothing of Wazuh can be shown. */
  missing?: boolean
  problem?: WazuhTrouble
  reading: boolean
  /** When a read of Wazuh began that did not finish in time. */
  unfinished?: Moment
  /** When the findings last changed. */
  updated: Moment
  /** When Wazuh was last looked at. */
  checked: Moment
  everyMinutes: number
  next: Moment
  again: Moment
  /** The data is too old and decisions are paused. */
  stale: boolean
  /** Whether there is a Wazuh server in the configuration. Those added on the page are among the connections. */
  wazuh: boolean
  /** Whether other scanners are read too. */
  fetches?: boolean
  /** All that is read by itself, Wazuh too: how many, when the last one was read, and what cannot be read. */
  connections: number
  synced?: Moment
  failing: { name: string; /** Empty when it never worked. */ since: Moment }[]
}
/** What a scanner looks at. Most answers leave the kind out for a host. */
export type AssetKind = 'host' | 'image' | 'app'
export type Kinds = Partial<Record<AssetKind, number>>
export type ExpiryRule = 'none' | 'optional' | 'required'
export type Approval = 'off' | 'analyst' | 'admin'
/** Which decisions that close a finding without a fix need a reason. */
export type ReasonRequired = 'off' | 'critical' | 'always'

export interface Summary {
  /** The usernames of people with a single sign-on, by the ID that their entries have as actor. */
  people?: Record<string, string>
  live: boolean
  /** Why a team reader sees no hosts. */
  noTeams?: string
  /** Somebody has the role team reader and can read the notes of decisions. Only people who decide hear it. */
  teamReaders?: boolean
  /** Only in the public demo; `copy` is null until the visitor changes something. */
  demo: { copy: string | null } | null
  user: User
  /** Whether FlawForge reads Wazuh. Other scanners hand in reports, with it or without it. */
  wazuh: boolean
  /** The names of all scanners that found something, Wazuh first. */
  scanners: string[]
  /** A report is old after so many days. */
  reportDays: number
  stale: boolean
  /** Why Wazuh is not read at all. */
  problem?: string
  updated: Moment
  sync: SyncState
  /** From unknown to critical: the index is the severity. */
  levels: Level[]
  /** The first one is needs-review, which means that nobody has decided yet. */
  states: string[]
  ruleStates: string[]
  expiryRules: Record<string, ExpiryRule>
  justifications: Record<string, string>
  topHosts: { id: string; name: string; kind: AssetKind; group: string; overdue: number; critical: number; open: number }[]
  criticalHosts: number
  criticalKinds: Kinds
  lateHosts: number
  lateKinds: Kinds
  activeDecisions: number
  unconfirmed: number
  /** Open findings that nobody reports any more. */
  unreported: number
  /** Of these, the ones whose program is missing in the list of their host. */
  unlisted: number
  /** Wazuh shows no installed programs, so nothing can prove that something was fixed. */
  noLists?: boolean
  /** For administrators: why the installed programs, which were there before, cannot be read. */
  listsWhy?: string
  overdue: number
  overdueBySeverity: number[]
  openBySeverity: number[]
  kevCVEs: number
  work?: Work
  kevPending: number
  kevOverdue?: number
  totals: number[]
  severities: number[]
  byStatus: number[][]
  groups: string[]
  /** Hosts, images and apps together. */
  hosts: number
  kinds: Kinds
  cves: number
  total: number
  critical: number
  pendingCVEs: number
  records: number | null
  /** Requests for an exception without an answer, for people who decide. */
  requests?: number
  agents: { total: number; byStatus: Partial<Record<string, number>>; noData: number; clean: number; noPrograms?: number; listLost?: number; reportedOld?: number; notJudged?: number; kernelGap?: number } | null
  unchecked?: Unchecked | null
  coverage?: Coverage | null
  /** Nobody could find out whether Wazuh checks the systems of the hosts. */
  systemsUnknown?: boolean
  /** For administrators: how many stored reports cannot be read. */
  unreadable?: number
  dashboardUrl: string | null
  staleDays: number
  fixVerifyDays: number
  fixConfirmHours: number
  checksHours: number | null
  fixed30: number | null
  checks: { enabled: boolean; error: string | null; updated: Moment | null; checks: number; policies: Team[]; /** Hosts that could not be read last time, and those of them without an earlier result. */ unread?: number; unknown?: number; /** The first reading is on its way, with how many hosts of how many. */ reading?: boolean; read?: number; of?: number } | null
  history: { date: Day; values: number[] }[]
  priority: PriorityRow[]
  revision: number
  /** Another one after somebody has taken something or given it back. */
  taken?: string
  expiring: number
  version: string
  sla: Sla
  owners: Team[]
  defaultExpiryDays: number
  maxExpiryDays: number
  notice: string
  approval: Approval
  /** People who can only read can ask for an exception. */
  askExceptions?: boolean
  /** How often somebody changed the settings. */
  settingsSaves?: number
  reasonRequired: ReasonRequired
  tickets: string
  /** Those that take tickets now, for the form of a ticket. */
  ticketSystems: { id: string; name: string; teams: string[] }[]
  waiting: number
  toApprove: number
  signIn: { local: boolean; sso: boolean; /** Only with single sign-on: for how long a token works after the last sign-in of who made it. */ tokenMakerDays?: number; /** Everybody from single sign-on sees all hosts. */ allHosts?: boolean }
  hostRules: number
  contextRules: number
  /** Some host is marked as reachable from the internet. */
  exposedHosts: boolean
  /** How many results of scanners are no vulnerabilities. */
  otherResults: number
  /** Whether some hosts have a maintenance window. */
  windows?: boolean
  ownDeadlines?: boolean
  myHosts: number
  mine: number
  /** Only with images. */
  versions?: Versions
  feeds: { loaded: boolean; updated: Moment | null; error: string | null; lists: 'cisa' | 'eu' | 'both'; /** Lists that count and are not loaded. */ missing?: string[] }
}

interface PriorityRow extends Rated {
  id: string
  pkg: string
  pending: number
  /** With those that are decided on, or that the filters of a list leave out. */
  allHosts: number
  critical: number
  kev: boolean
  epss?: Epss | null
  due?: Day | null
  overdue: number
  kinds?: Kinds
}
export interface CveRow extends PriorityRow {
  multiple?: boolean
  total: number
  /** Findings per severity. */
  counts: number[]
  scanners?: string[]
  taken?: HeldBy | null
}
/** Who takes care of the findings of a row: on how many hosts, on how many the reader, and the first three names. */
export interface HeldBy {
  hosts: number
  mine: number
  names: string[]
}
/** A rating of your own for a CVE: higher than the one of the scanner, with a reason. */
export interface OwnRating {
  id: string
  severity: Level
  scope: string
  value?: string
  /** On how many hosts it is higher than the rating of the scanner now. */
  hosts: number
  reason: string
  actor: string
  name: string
  at: Moment
}
/** Who takes care of a CVE on one host. */
export interface Holder {
  actor: string
  name: string
  at: Moment
}
/** What came of taking or giving back. */
export interface Taking {
  hosts: number
  /** Hosts that stay with somebody else, and who these are. */
  others: number
  names: string[]
  /** What was taken just now, without what one had before. */
  taken?: string[]
}
export interface PackageRow extends Rated {
  pkg: string
  cves: number
  hosts: number
  findings: number
  pending: number
  critical: number
  overdue: number
  kev: number
  due?: Day | null
  /** The fixed version per operating system. */
  fixVersions?: Record<string, string>
  fixed: number
  noFix: number
  scanners?: string[]
  /** What the hosts are, when images and apps are among them. */
  kinds?: Kinds
  fixes: { pending: number; critical: number; overdue: number }
}
/** Open findings: those nobody has decided on, and those that are investigated or to be remediated. */
export interface Tally {
  findings: number
  critical: number
  exploited: number
  late: number
  /** Nobody has decided on them yet. */
  pending: number
}
/** One update of the patch plan. Its figures leave out what the steps before it remove. */
export interface PlanStep extends Tally {
  key: string
  name: string
  packages?: string[]
  fixVersions: Record<string, string>
  /** For a step that is a Windows, with the list of Windows updates: per operating system, the number of the update that brings the build, or nothing when it is not known. */
  windowsUpdates?: Record<string, string>
  hosts: number
  cves: number
  /** The names of the first hosts. */
  first: string[]
  /** Findings that go only when another update is installed too. */
  shared: number
  /** Everything that is gone after this step. */
  after: Tally
  /** The day on which the vendor has stopped to repair this program. */
  ended?: Day
  /** The installed versions with findings, the most used first. */
  versions?: { version: string; hosts: number }[]
  /** Hosts for which no scanner has said which version is installed. */
  unversioned?: number
  /** Those of them for which Wazuh was not asked yet. */
  unsynced?: number
}
export interface PlanWindow extends Tally {
  /** Empty for the hosts without a window. */
  day: Day
  names?: string[]
  /** The host groups of these hosts. */
  groups: string[]
  hosts: number
  steps: { n: number; hosts: number }[]
}
export interface Plan {
  /** A plan is about hosts, about images or about apps, never about two of them. */
  kind: AssetKind
  /** How many there are of each. */
  kinds: Kinds
  /** Who found something open here. */
  scanners: string[]
  hosts: number
  all: Tally
  steps: PlanStep[]
  possible: Tally
  updates: number
  noFix: Tally & { hosts: number; scanners: string[]; why?: Partial<Record<string, number>>; packages: (Tally & { key: string; name: string })[]; more: number }
  unsupported: { name: string; ended: Day; hosts: number }[]
  support: SupportCount[]
  windows: PlanWindow[]
  windowNames: string[]
  /** Every operating system of these hosts, also those without an update. Only when it was asked for. */
  systems?: SystemRow[]
  /** With of=nofix: what no update removes. Updates says how many there are. */
  unfixed?: UnfixedRow[]
  /** With of=ends. */
  ends?: EndRow[]
  /** With of=ends: Wazuh was not asked yet for the installed programs of some hosts, so only those with findings are known. */
  programsUnsynced?: boolean
}
/** A package, or a system in one edition and version, with findings that no update removes. */
export interface UnfixedRow extends Tally, Pick<PlanStep, 'versions' | 'unversioned' | 'unsynced'> {
  key: string
  name: string
  /** The full name of a system. */
  system?: string
  edition?: string
  version?: string
  /** A key of noFixNames. */
  why: string
  /** The day on which the vendor has stopped to repair it. */
  ended?: Day
  hosts: number
}
/** A system in one edition and version, or a program, that has no support for long. */
export interface EndRow extends Support, Tally, Pick<PlanStep, 'versions' | 'unversioned' | 'unsynced'> {
  /** The name of a system without edition and version. */
  system: string
  edition: string
  version: string
  hosts: number
  /** Hosts on which Wazuh reports nothing about the system itself. */
  unchecked: number
}
export interface SystemRow extends Tally {
  name: string
  /** Such as Pro. Empty when it has none. */
  edition: string
  /** The release or service pack, with the build of Windows. */
  version: string
  hosts: number
  /** Hosts that need an update. */
  toUpdate: number
  versions: string[]
  /** The keys of the updates among the steps. */
  steps: string[]
  /** Findings for which no version with a fix is known. */
  unfixed: number
  /** Hosts on which Wazuh reports nothing about the system itself. */
  unchecked: number
  support: Support | null
}
export interface StepHost extends Tally {
  id: string
  name: string
  group: string
  stale?: string | null
  context?: HostContext | null
  /** Where an image runs. */
  used?: string[]
  /** The installed versions with findings. */
  versions?: string[]
  /** There are none because Wazuh was not asked yet. */
  unsynced?: boolean
}
export interface NotWritten {
  why: string
  count: number
  names: string[]
}
export interface PlanCommands {
  blocks: { manager: string; hosts: string[]; text: string }[]
  leftOut: NotWritten[]
  playbook: string
}
/** What marking a step does; what does not fit in one save is left. */
export interface Marked {
  cves: number
  findings: number
  leftCVEs: number
  leftFindings: number
  fingerprint: string
  /** For how many the list of programs last showed a version with the flaw, and one of these. */
  stillThere?: number
  such?: string
}
/** Until when the vendor repairs a system or program. */
export interface Support {
  name: string
  kind: 'system' | 'program'
  ends: Day
  state: 'ended' | 'soon' | 'depends' | 'paid' | 'stays' | 'unknown' | 'later'
  /** What an administrator said: a contract, or until when and why it stays without support. */
  paid?: boolean
  until?: Day
  reason?: string
  /** Why no day can be named; ends is empty then, as when it is unknown. */
  depends?: string
  /** Empty when nobody knows. */
  page: string
}
export interface SupportCount extends Support {
  hosts: number
  kinds: Kinds
}
export interface SupportRule {
  match: string
  until: Day
  paid: boolean
  reason: string
}
export interface HostContext {
  critical?: boolean
  exposed?: boolean
  control?: string
  window?: string
  next?: Day | null
}
/** Hosts on which Wazuh reports no flaw of the operating system itself, on none with the same system. */
/** Programs of a host for which the findings and the list of programs do not fit together, with one of them as an example. */
export interface Misfit {
  programs: number
  /** There can be more than that. */
  more?: boolean
  name: string
  version: string
  now?: string
  with?: number
  of?: number
}
export interface Unchecked {
  hosts: number
  systems: { name: string; hosts: number }[]
}
export interface Agent {
  status: string
  lastSeen?: Moment
  groups?: string[]
  version?: string
}
export interface ImageState {
  /** Without the tag: all versions of the image share it. */
  name: string
  newest: boolean
  /** There is a newer one, and nothing is known to run this one. */
  older: boolean
  runs: boolean
  /** The same build under another tag, which stands for both. */
  as?: string
  /** Findings that the newer version does not have, although nothing shows a repair. They stay open here. */
  unproven?: number
}
/** One line of the versions of an image. */
export interface ImageVersion {
  id: string
  name: string
  at: Moment
  /** When it was built or pushed is known; otherwise `at` is when it was seen first. */
  dated: boolean
  newest: boolean
  older: boolean
  runs: boolean
  unproven?: number
  /** The same build as the one that is shown. */
  same: boolean
  total: number
  open: number
  overdue: number
}
/** How much of the figures is about older versions of images, or about other tags of the same build. */
export interface Versions {
  /** Images, when all versions of one count once. */
  names: number
  /** Versions and tags that are counted besides. */
  again: number
  findings: number
  open: number
  pending: number
  critical: number
  overdue: number
}
export interface Host {
  id: string
  kind: AssetKind
  scanners?: string[]
  /** The time of its latest report; missing when only Wazuh knows it. */
  reported?: Moment
  name: string
  /** Only for images: which version it is. */
  image?: ImageState | null
  group: string
  os: string
  wazuh?: Agent | null
  stale?: string | null
  context?: HostContext | null
  hadFindings?: boolean
  /** Its system, when Wazuh does not seem to check it. */
  uncheckedSystem?: string
  /** The same when only a few hosts have this system, so that nobody can tell. */
  unsureSystem?: string
  /** Wazuh has no list of its programs. */
  noPrograms?: boolean
  /** A package that every system needs and that is missing in the list of its programs; "*" when no package is left. */
  listLost?: string
  /** A program that Wazuh reports here although the list of programs does not have it. */
  listWithout?: string
  /** The day on which that list counts as complete again. */
  listWithoutUntil?: string
  /** Findings about versions that the host does not have any more. */
  reportedOld?: Misfit
  /** Nothing is reported for versions that have findings on most other hosts. */
  notJudged?: Misfit
  kernelGap?: boolean
}
export interface HostRow extends Host {
  team?: string | null
  total: number
  pending: number
  critical: number
  overdue: number
  /** Open findings that nobody reports any more. */
  unreported?: number
  /** Open findings that only a restart removes: the repaired kernel is installed, and the one before still runs. */
  restart?: number
}
interface CheckRow {
  key: string
  id: number
  policy: string
  policyName: string
  title: string
  compliance?: string[]
  hosts: number
  assessed: number
}
/** What a scanner found that is no vulnerability, such as an expired certificate. */
interface OtherResult {
  title: string
  check: string
  severity: Level
  scanner: string
  host: string
  name: string
  where?: string
  scanned?: Moment
}
export interface TicketRow {
  id: string
  /** Empty for a step of the plan: `update` is its key then, and `findings` how many CVEs it removes. */
  cve: string
  update?: string
  findings?: number
  /** Of a ticket for an update: what all its hosts are. */
  kind?: AssetKind
  system?: string
  /** The system in a sentence: "Jira". */
  in?: string
  /** Nothing when the system cannot be read. */
  state?: 'open' | 'closed' | 'gone' | 'unsure' | 'lost'
  word?: string
  read?: Moment
  /** It was there already, and FlawForge did not know it. */
  taken?: boolean
  /** Of a ticket without hosts left: whether everything is proven to be fixed. */
  proven?: 'yes' | 'no'
  pkg: string
  number?: string
  url?: string
  title: string
  team: string
  teamName: string
  actor: string
  name?: string
  at: Moment
  count: number
  left: number
}
export interface Decision {
  id: string
  cve?: string
  scope?: string
  value?: string
  label?: string
  hostNames?: string[]
  severity?: string
  state?: string
  future?: boolean
  owner?: string
  ownerGroup?: string
  actor: string
  name?: string
  at: Moment
  expires?: Day | null
  reason?: string
  justification?: string
  count?: number
  /** For a scope of many hosts: how many are in it now, how many of them are covered, and how many of the others await review. */
  inScope?: number
  holds?: number
  unreviewed?: number
  revokes?: string
  approves?: string
  replaces?: string
}
/** The account is certain; the name is what the person or an administrator chose. */
export interface Approver {
  actor: string
  name?: string
  at: Moment
  /** Both accounts have the same name or mail address. */
  same?: boolean
}
/** Why a decision in force covers nothing now, by the hosts it was saved for. */
export interface EmptyDecision {
  gone?: number
  /** Images of which another version is there. */
  replaced?: number
  /** With a proof. */
  fixed?: number
  missing?: number
  /** They have it, but this decision does not count there. */
  other?: number
  rule?: boolean
  unsure?: boolean
}
export interface DecisionRow extends Decision {
  /** Of an entry that ends another one: it was a request, and somebody said no. */
  rejected?: boolean
  empty?: EmptyDecision | null
  /** It waits for an approval, and the account that asks has the name of the reader. */
  samePerson?: boolean
  /** Somebody made it who decides only on the hosts of the own teams. */
  byTeam?: boolean
  approval?: Approver
  kev?: boolean
  /** The package that its CVE is listed under. */
  pkg?: string
  active: boolean
  waiting: boolean
  editWaiting: boolean
  covered: number | null
  overdue: number | null
  unconfirmed: number | null
  confirmed: boolean
  due?: Day | null
  own?: boolean
  mayApprove?: boolean
  outdated?: boolean
  before?: { state: string; expires?: Day | null } | null
  /** Only for one decision about many findings, which has no CVE. */
  many?: { findings: number; cves: number; hosts: number; holds: number }
}

/** What the list of one decision for many findings was made by: a package, or no fix known, and what makes that smaller. */
export interface SetChoice {
  package?: string
  noFix?: boolean
  severity: 'low' | 'medium' | 'high'
  group?: string
  team?: string
  system?: string
  kind?: AssetKind
}
export interface SetPreview {
  choice: SetChoice
  text: string
  count: number
  cves: number
  hosts: number
  bySeverity: number[]
  leftOut: { why: string; count: number }[]
  /** Everything open on these hosts. */
  openThere: number
  overdue: number
  /** On the day on which it ends. */
  overdueThen: number
  criticalHosts: number
  kinds: Kinds
  noFix: number
  /** CVEs without a value in the list of chances. */
  withoutEPSS: number
  top: { id: string; severity: Level; hosts: number }[]
  topHosts: { id: string; name: string; count: number }[]
  expires: Day
  longest: number
  fingerprint: string
}
export interface BackCount {
  why: string
  text: string
  count: number
  at?: Moment
}
export interface SetEnding {
  how: string
  at?: Moment
  name?: string
  actor?: string
  reason?: string
}
/** One decision for many findings. */
export interface DecisionSet {
  id: string
  choice: SetChoice
  text: string
  state: 'active' | 'waiting' | 'ended'
  reason: string
  owner: string
  actor: string
  name: string
  at: Moment
  expires: Day
  again?: string
  count: number
  cves: number
  hosts: number
  bySeverity: number[]
  holds: number
  /** On hosts that are not there now. */
  away: number
  back: BackCount[]
  approval?: Approver
  ended?: SetEnding
  own: boolean
  undo: boolean
  mayApprove: boolean
  samePerson?: boolean
  /** For one that waits: what approving it would accept. */
  today?: SetPreview
  /** For one in force: how many other findings fit the same choice. */
  new?: number
}
/** The decision for many findings that holds for a finding. */
export interface SetRef {
  id: string
  text: string
  cves: number
  findings: number
}

/** The lists of the app, and what their rows are. The last five are decisions. */
export interface ListRows {
  vulnerabilities: CveRow
  hosts: HostRow
  packages: PackageRow
  checks: CheckRow
  'other-results': OtherResult
  tickets: TicketRow
  active: DecisionRow
  rules: DecisionRow
  expiring: DecisionRow
  approvals: DecisionRow
  'my-teams': DecisionRow
}
export type ListKind = keyof ListRows
export interface List<Row> {
  total: number
  items: Row[]
  /** Only for CVEs: the findings behind the rows, and the counts next to the filters. */
  findings?: number
  /** The name of the host that the list is narrowed to. */
  host?: string
  scope?: number[][]
  risk?: { overdue: number; kev: number; mine: number; unconfirmed: number; unreported: number; /** Their program is not in the list of its host. */ unlisted: number; fixable: number; taken: number; noFix: Partial<Record<string, number>> }
  /** Null when all of them came. */
  limit: number | null
  offset: number
}

/** What is shown about a decision on one host, on the host page and in the CVE panel. */
/** A finding that Wazuh does not report any more, but whose program is still installed. */
export interface Lost {
  /** The program is the kernel that the host still runs; the installed one does not have the flaw. */
  runs?: boolean
  since: Day
  program?: string
  /** This version surely has the flaw. */
  sure: boolean
  /** The version that repairs it, when Red Hat says so. */
  limit?: string
  /** Of a report: which scanner does not have it any more, why it is still open (see changes.ts), and how many scans have looked for it since. */
  by?: string
  why?: string
  scans?: number
  /** Of a package that was updated: from which version to which, in words. */
  seen?: string
  /** The programs of the host were looked at since then. */
  checked: boolean
  /** What the last whole list of programs showed in a version that surely has the flaw. */
  flawed?: string
  /** The day since which the list of a Windows host does not have the program any more. That is no repair. */
  missing?: string
  /** The version with the flaw was beside another one on the host, and is only missing since. */
  beside?: string
}
export interface HostDecision {
  state: string
  owner?: string
  justification?: string
  expires?: Day | null
  rule?: boolean
  raised?: boolean
  /** An old decision had closed this. It does not come back when a newer one ends, because decisions need approval. */
  closedBefore?: boolean
  /** The CVE is known to be exploited, since this day or empty when nobody says since when, and nothing says that the decision was made with that knowledge: it came onto the list later, or the list was not there. */
  exploitedLater?: string
  /** The risk was accepted while no fix was known, and one is known now. */
  fixedLater?: boolean
  /** `by` is a name, and empty when only the account is known. */
  waiting?: { state: string; by: string; actor: string; edit: boolean }
  /** Who marked it as fixed when no scanner confirmed that in time. */
  unconfirmed?: { at: Moment; by: string; actor: string }
  lost?: Lost
  /** Who has marked it as fixed, when nobody reports it any more. */
  markedBy?: string
  acceptedWith?: SetRef
  /** Who made the decision that counts here, and who approved it. */
  by?: Approver & { approval?: Approver }
}
export interface CveHost extends Host, HostDecision, Rated {
  /** No update removes it: the reason. */
  noFix?: string
  seen?: Day | null
  due?: Day | null
  overdue: boolean
  team?: string | null
  /** Who takes care of it. */
  taken?: Holder | null
  /** Whether the filters on packages and on steps of the plan let it through; missing without them. */
  listed?: boolean
}
export interface PastDecision extends Decision {
  status: string
  approval?: Approver
  /** Of the first hosts, and how many there were. */
  names?: string[]
  covered?: number
  /** The IDs of the hosts that it was for and that still have the vulnerability, when it is over. */
  same?: string[]
}
export interface CveDetail {
  id: string
  pkg: string
  multiple?: boolean
  hosts: CveHost[]
  /** The ratings of your own that are in force, the newest first. */
  ratings?: OwnRating[]
  kev?: { added: Day; ransomware?: boolean; /** When more than the list of CISA counts. */ lists?: { list: 'cisa' | 'eu'; since: Day }[] } | null
  epss?: Epss | null
  history: PastDecision[]
}
export interface Fix {
  version: string
  exact: boolean
}
/** How much of the open work can be done at all: the findings that an update removes, and the others by reason. */
export interface Work {
  open: number
  fixable: number
  noFix: Partial<Record<string, number>>
}
export interface Installed {
  /** Why there is no fixed version, when the scanner says so. */
  noFix?: string
  pkg: string
  version: string
  fix: Fix | null
  scanner?: string
  /** The fixed versions in the words of a report. */
  fixed?: string
  /** For the Windows of a host, with the list of Windows updates: the number of the update that brings the fixed build, or nothing when it is not known. */
  windowsUpdate?: string
  /** Files or ports, from a report. */
  where?: string[]
}
/** One package behind a finding, in one version. What is missing or empty is not known. */
export interface BehindFinding {
  scanner: string
  pkg: string
  version: string
  fix: Fix | null
  fixed?: string
  /** Why there is no fixed version, when the scanner says so. */
  noFix?: string
  /** The rule of Wazuh for the versions with the flaw. */
  rule?: string
  /** Whose word the limit is, when the scanner names somebody else. */
  source?: string
  where?: string[]
  /** The last report of this scanner does not have it any more. */
  kept?: boolean
}
export interface LastLook {
  scanner: string
  at: Moment | null
  /** Of Wazuh: the last sign of life of the agent. */
  agentSeen?: Moment
  limits?: string
}
/** Why one host has one CVE. */
export interface Why {
  cve: string
  host: string
  name: string
  kind: AssetKind
  group: string
  os: string
  state: string
  seen: Day
  scanners: string[]
  packages: BehindFinding[]
  packagesUnsure?: boolean
  looks: LastLook[]
  stale: string | null
  lost?: Lost
  closes: string[]
  unknown: string[]
}
export interface CveInfo {
  description?: string
  published?: Moment
  cvss?: { base: number; version?: string } | null
  source?: string
  links?: string[]
  evaluating?: number
}
export interface Change {
  day: Day
  cve: string
  host: string
  name: string
  /**
   * Restored: it counted as fixed because its program was missing, and the program is back. Found-again and no-record are fixes
   * that do not count, in the list of a time.
   */
  kind: 'fixed' | 'reopened' | 'unreported' | 'restored' | 'found-again' | 'no-record'
  /** Of reopened: the scanner that found it again. */
  by?: string
  /** Of unreported, see changes.ts. */
  why?: string
  /** What was seen, in words. */
  proof?: string
  severity: Level
  /** Of this host. Missing when it was not recorded. */
  pkg?: string
  days: number | null
  ontime: boolean | null
}
/** A report that opened or closed findings on a host. */
export interface ReportChange {
  at: Moment
  /** Who brought it: a person, a token or the connections that fetched it. */
  name: string
  actor: string
  scanner: string
  asset: string
  new: number
  gone: number
  /** Of those that are gone: nothing shows a repair. */
  left: number
  /** Why the whole image or app is gone. */
  why?: 'not-listed' | 'left-out' | 'renamed'
}
/** Fixes that do not count as fixed: the finding was found again, or nothing says what was seen. */
export interface NotFixed {
  cameBack: number
  unproven: number
}
export interface Changes extends NotFixed {
  days: number
  since: Day
  /** The day of the first fix or return that is noted at all. */
  recorded?: Day
  fixed: number
  reopened: number
  medianDays: number | null
  ontime: number | null
  bySeverity: { fixed: number; medianDays: number | null; ontime: number | null; reopened: number }[]
  perDay: { day: Day; kind: 'fixed' | 'reopened'; n: number }[]
}
/** An insecure setting that stays as it is. */
export interface AcceptedCheck {
  key: string
  title: string
  policy: string
  reason: string
  /** Nothing for no end. */
  until?: Day
  actor: string
  name?: string
  at: Moment
  over: boolean
}
export interface Comment {
  id: string
  actor: string
  name?: string
  at: Moment
  text: string
  own: boolean
  deleted?: { at: Moment; actor: string; name?: string }
}
interface HostCve extends HostDecision, Rated {
  id: string
  pkg: string
  kev: boolean
  epss?: Epss | null
  due?: Day | null
  overdue: boolean
  scanners?: string[]
}
/** The latest report of one scanner about a host, image or app. */
export interface Sighting {
  id: string
  scanner: string
  version?: string
  name: string
  address?: string
  os?: string
  /** Where an image runs. */
  used?: string[]
  scanned: Moment
  /** Why the report is not complete. */
  partial?: string
  /** The scan saw the host only from the network. That is usual for many, and no fault. */
  noSignIn?: string
  /** Findings that the report does not have and that stay, because of one of the two. */
  kept?: number
  old: boolean
  /** Since when an image has not been seen running any more. It leaves after some days, which is no fix. */
  stopped?: Moment
}
/** The same in the list of all reports. */
export interface Reported extends Sighting {
  kind: AssetKind
  group?: string
  received: Moment
  by?: string
  findings: number
  /** Entries without a CVE. */
  skipped?: number
  /** What the first of them are called instead, 20 at most. Missing for a report from before the names were kept. */
  noCve?: string[]
  /** Its ID and its name in the list of hosts. */
  host: string
  shown: string
  scanners: string[]
  joined: boolean
  alone?: boolean
  /** The connections it came from, when it was fetched. */
  from?: string[]
  perhaps?: Double
}
/** A host of reports that may be the same machine as another one. Only a person can say so. */
export interface Double {
  /** The reports about it. */
  assets: string[]
  host: string
  name: string
  other: string
  otherName: string
  /** What contradicts: the names or addresses of both. */
  why: 'address' | 'name'
  here: string[]
  there: string[]
  /** An earlier version has joined them. */
  joined: boolean
}
export interface Source {
  scanner: string
  /** FlawForge asks it by itself; otherwise its reports are handed in. */
  read: boolean
  assets: number
  findings: number
  last: Moment
  checked?: Moment
  old: number
  stale: boolean
  /** What people and scripts handed in, without what connections fetched. */
  handed: { assets: number; findings: number; last?: Moment; old: number }
}
export interface Sources extends List<Source> {
  wazuh: boolean
  days: number
  /** Where a script sends a report, and the whole command. */
  address: string
  example: string
  limits: { assets: number; scanners: number; bytes: number }
  /** So many reports are about hosts that may be the same machine as another one. */
  perhaps: number
  /** Something keeps reports from being taken over, and it does not pass by itself. */
  blocked?: { problem: string; do: string }
  /** For administrators: stored reports that cannot be read. */
  unreadable?: UnreadableReport[]
  /** For administrators: assets whose reports were refused today because their history of the day is full. */
  refused?: RefusedAsset[]
}
/** An asset whose reports were refused, how often today, and from when they are taken over again. */
export interface RefusedAsset {
  asset: string
  times: number
  last: Moment
  until: Moment
}
export interface UnreadableReport {
  id: string
  since?: Moment
  name?: string
  scanner?: string
  cves?: number
}
/** Something that FlawForge reads by itself. */
export interface Connection {
  /** Which Wazuh its records show, and the highest version of its agents. */
  version?: string
  /** Wazuh shows no installed programs, so nothing can prove that something was fixed. */
  noLists?: boolean
  /** For administrators: why the installed programs, which were there before, cannot be read. */
  listsWhy?: string
  id: string
  name: string
  kind: string
  title: string
  scanner: string
  /** For administrators. */
  host?: string
  /** By the configuration of the server, and how many of its settings were changed on the page. */
  configured: boolean
  changed: number
  minutes?: number
  state: 'new' | 'ok' | 'problem' | 'paused' | 'waits' | 'vanished' | 'ignored' | 'unreadable'
  running: boolean
  good?: Moment
  tried?: Moment
  since?: Moment
  next?: Moment
  problem?: string
  do?: string
  reports: number
  assets: number
  findings: number
  /** Images that do not run any more, but are still shown for so many days. */
  stopped: number
  goneDays?: number
  bad?: string[]
  badCount?: number
  unread?: string[]
  note?: string
  /** Findings that are gone all at once. An administrator can say that this is right. */
  doubts?: { sort: string; text: string; images: number }[]
}
export interface TicketSystem {
  id: string
  name: string
  kind: string
  title: string
  host?: string
  configured: boolean
  changed: number
  /** IDs of the teams whose tickets go there by default. */
  teams: string[]
  /** Whether the state of its tickets can be read, and whether it gets a comment when everything is fixed. */
  reads: boolean
  comments: boolean
  state: Exclude<Connection['state'], 'new'>
  good?: Moment
  since?: Moment
  problem?: string
  do?: string
}
export interface ConnectionField {
  id: string
  label: string
  hint?: string
  example?: string
  type: 'text' | 'secret' | 'number' | 'switch' | 'choice' | 'list' | 'teams' | 'certificate'
  needed?: boolean
  more?: boolean
  /** Says where a password goes: the one of the field `for`, or all of them. */
  target?: boolean
  for?: string
  choices?: string[]
  min?: number
  max?: number
}
export interface ConnectionKind {
  id: string
  title: string
  about: string
  fields?: ConnectionField[]
}
export type Connections = Settable<Connection>
export type TicketSystems = Settable<TicketSystem>
interface Settable<Item> {
  items: Item[]
  kinds: ConnectionKind[]
  /** `may`: this person can change connections here. `ignored`: changes that do not count, because that is switched off. */
  editing: { on: boolean; may: boolean; key: boolean; ignored: number }
}
export interface ConnectionDetail {
  connection: Pick<Connection, 'id' | 'name' | 'kind' | 'state' | 'problem' | 'do'>
  mark: string
  values: Partial<Record<string, unknown>>
  /** What the configuration of the server says, if it has this connection. */
  configuration?: Partial<Record<string, unknown>>
  set: Partial<Record<string, { by: string; at: Moment }>>
  password: { set: boolean; configured?: boolean; here?: boolean; by?: string; at?: Moment }
  /** That of the second part of a source, such as the Wazuh API. */
  secondPassword?: ConnectionDetail['password']
  history: { at: Moment; actor: string; name: string; action: string; changes?: { field: string; from: unknown; to: unknown }[] }[]
}
export interface ConnectionRequest {
  kind?: string
  mark?: string
  values?: Record<string, unknown>
  password?: string
  secondPassword?: string
  back?: boolean
  secondBack?: boolean
  reset?: boolean
  findings?: 'keep' | 'forget'
}
export interface CheckResult {
  works: boolean
  text: string
  do?: string
}
/** What one report changed for one asset. */
export interface Taken {
  id?: string
  scanner: string
  kind: AssetKind
  name: string
  host?: string
  scanners: string[]
  first: boolean
  findings: number
  new: number
  gone: number
  /** Of them, those that nothing shows a repair of. */
  left?: number
  /** CVEs that the scanner was told to leave out. */
  ignored?: number
  skipped: number
  /** What the first of the skipped entries are called instead of a CVE, 20 at most. */
  noCve?: string[]
  partial?: string
  noSignIn?: string
  kept?: number
  /** Of those that are kept: critical and known exploited ones that can leave when the report is sent again as complete. */
  critical?: number
  refused?: string
  /** What the report could not change, and why. */
  stays?: string
}
interface HostPolicy {
  policy: string
  name: string
  score: number
  fail: number
  failed: { key: string; title: string }[]
}
export interface HostDetail extends Host {
  /** Of a host with a finding in a kernel: the kernel that runs (empty: not known), and the CVEs that only a restart removes. */
  kernel?: { running: string; restart: string[] }
  total: number
  pending: number
  critical: number
  beforeWindow: number | null
  /** Of a host that a rule gives other days than the normal ones, before the share of business-critical hosts. */
  deadlines?: { rule?: string; days: Sla['days']; kev: number }
  team?: string | null
  teamName: string | null
  /** The Wazuh servers that know it, when there are several. */
  servers?: string[]
  /** Its address in the Wazuh dashboard, when that is known. */
  inWazuh?: string
  checks: HostPolicy[] | null
  cves: HostCve[]
  reports?: Sighting[]
  /** Of an image, the newest first. */
  versions?: ImageVersion[]
  support?: Support[]
  perhaps?: Double[]
}
/** A host whose configuration checks could not be read last time. */
export interface UnreadHost {
  id: string
  name: string
  /** Its earlier results are still shown. */
  earlier: boolean
}
export interface CheckDetail extends CheckRow {
  description?: string
  rationale?: string
  remediation?: string
  hostList: { id: string; name: string; group: string; os: string; team?: string }[]
}
export interface TeamRow extends Team, NotFixed {
  hosts: number
  /** What they are. */
  kinds: Kinds
  total: number
  open: number
  pending: number
  critical: number
  overdue: number
  kev: number
  decisions: number
  fixed: number
  reopened: number
  ontime: number
  medianDays: number | null
}
export interface TeamDetail extends TeamRow {
  days: number
  trend: { day: Day; open: number; overdue: number }[]
  topHosts: Summary['topHosts']
}

export interface FeedPart {
  version?: string
  from: string
  at: Moment
  /** Of the newest entry. */
  day: string
  /** From so many days on it counts as old. */
  oldAfter: number
  old: boolean
}
export interface About {
  version: string
  live: boolean
  source: string
  /** Minutes between two complete reads. */
  refreshMinutes: number
  /** Minutes between two looks at what changed; 0 when only complete reads are made. */
  listenMinutes: number
  updated: Moment
  checked: Moment
  refreshSeconds: number
  stale: boolean
  /** The last read failed; the data before it is still good. */
  failed?: boolean
  hosts: number
  cves: number
  pairs: number
  records: number | null
  events: number
  active: number
  sla: Sla
  feeds: {
    kev: number
    epss: number
    kevFrom: FeedPart | null
    epssFrom: FeedPart | null
    eu: number
    euFrom: FeedPart | null
    lists: 'cisa' | 'eu' | 'both'
    hours: number
    error: string | null
    off: boolean
    links: { kev: string; epss: string; eu: string; euPage: string }
  }
}

export interface HostRule {
  match: string
  team: string
}
interface HostFacts {
  match: string
  critical?: boolean
  exposed?: boolean
  control?: string
  window?: string
}
interface Recipients {
  team: string
  emails: string[]
  /** Without it, everything is sent there. */
  only?: 'weekly'
}
export interface SettingValues {
  sla: Sla
  /** Other days for some hosts, by group, name or owner team. The first fitting rule counts. */
  deadlineRules?: { match?: string; team?: string; days: Sla['days']; kev: number }[]
  owners: Record<string, string>
  hostOwners: HostRule[]
  hostContext: HostFacts[]
  defaultExpiryDays: number
  maxExpiryDays: number
  /** After so many days without being found again something may leave unproven; 0: never by itself. */
  quietDays: number
  supportMonths: number
  scanDays: number
  support: SupportRule[]
  notice: string
  approval: Approval
  reasonRequired: ReasonRequired
  /** Whether team readers see why something was decided and by whom. Missing: hidden. */
  teamReaderNotes?: 'hidden' | 'shown'
  askExceptions?: 'off' | 'readers'
  appearance: Appearance
  notify: { enabled: boolean; hour: number; weekday: number | null; dueDays: number; recipients: Recipients[]; /** From which severity on new findings are announced. Missing for none. */ newFindings?: 'critical' | 'high'; /** On which day the report about the month before goes out. Missing for none. */ monthDay?: number; /** Who gets that report alone. */ monthlyRecipients?: Recipients[] }
}
/** How the pages look. The words are those of public/looks.css. */
export interface Look {
  look: string
  mode: string
  density: string
  layout: string
  /** auto, or a code such as de. */
  language: string
  /** The blocks of Overview, see src/pages/overview/blocks.ts. */
  overview: string
}
export interface Appearance extends Look {
  /** Such as #0b5fa5, or empty for the colour of the look. */
  accent: string
  /** The name of the organization, or empty. */
  organization: string
}
export interface CurrentLook {
  /** What the person chose. The rest is as for everybody. */
  own: Partial<Look>
  everyone: Appearance
  /** The address of the logo of the organization. */
  logo: string | null
}
export type SettingKey = keyof SettingValues
export interface Settings {
  values: SettingValues
  /** The values of the Helm chart. */
  defaults: SettingValues
  /** The names of those that were changed in the app. */
  overrides: SettingKey[]
  channels: { mail: boolean; webhook: boolean; events?: { sent?: Moment; problem?: string; leftOut?: number } }
  revision: number
  history: { at: Moment; name: string; changed?: string[]; /** With the earlier and the new values. */ text: string }[]
}
export type TokenKind = 'read' | 'reports' | 'decisions' | 'calendar'
export interface Token {
  id: string
  name: string
  kind: TokenKind
  /** Of a calendar: its owner team; without it, all. */
  team?: string
  by: string
  created: Moment
  expires: Moment
  used: Moment | null
  ended: boolean
  /** Only when somebody from single sign-on made it. Without a last sign-in, the days count from when it was made. */
  makerSignIn?: { last: Moment | null; suspends: Moment; suspended: boolean }
}
export type Role = 'team-reader' | 'team-analyst' | 'reader' | 'analyst' | 'admin'
export interface Account {
  username: string
  name: string
  role: Role
  groups?: string[]
  disabled?: boolean
  locked?: boolean
  mustChange?: boolean
  lastLogin?: Moment
}
export interface SavedView {
  id: string
  name: string
  /** The address of the page with its filters. */
  path: string
  /** It opens first. */
  start: boolean
}
export interface Views extends List<SavedView> {
  /** The page that opens first, when somebody chose one that is not a saved view. */
  startPage: string | null
}

/** The answer after decisions were saved: their ids for Undo, and whether a colleague has to approve them. */
export interface Saved {
  ids: string[]
  /** The decision that was there already, when one was sent and nothing changed. */
  same?: string
  waiting: boolean
  /** How many were there already, word for word. Nothing was saved for them. */
  unchanged?: number
}
/** Somebody who can only read asks for an exception. It is no decision. */
export interface ExceptionRequest {
  id: string
  at: string
  cve: string
  /** For the person who asked: only the hosts that this person sees now. */
  hosts: { id: string; name: string }[]
  reason: string
  /** The last day that is wished. */
  until: string
  /** Who asked. Only people who decide get it. */
  actor?: string
  name?: string
  answer: null | {
    at: string
    refused: boolean
    reason?: string
    /** Only people who decide get it, and who answered. */
    decision?: string
    /** What was decided, as it was when the answer was given. */
    state?: string
    expires?: string
    waiting?: boolean
    /** What became of it since: waiting, approved, rejected or ended. */
    now?: string
    actor?: string
    name?: string
  }
}
/** What an analyst fills in for every decision. */
export interface Terms {
  state: string
  owner: string
  justification: string
  expires: string
  reason: string
}
export interface DecisionRequest extends Terms {
  cve: string
  scope: string
  value: string
  severity: string
  future: boolean
  hosts?: string[]
  fingerprint?: string
}
export interface Preview {
  count: number
  fingerprint: string
  protectedCount: number
  previous: number
}

/** What the VEX file of a vendor says, and which open findings it fits. */
export interface VexStatement {
  cve: string
  status: string
  justification: string
  note: string
  products: string[]
  moreProducts: number
  hosts: { id: string; name: string }[]
  left: { why: string; count: number }[]
  fixed: string[]
  reason: string
}
export interface VexAnswer {
  format: string
  author: string
  file: string
  checksum: string
  statements: VexStatement[]
}

/** Hosts by whether a scanner looked at them in the last days. */
export interface Scans {
  hosts: number
  scanned: number
  notScanned: number
  unknown: number
}
export interface Coverage extends Scans {
  days: number
  teams?: (Scans & { id: string; name: string })[]
}

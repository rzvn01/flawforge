import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { App } from './App'
import { listKinds } from './address'
import { showFullTexts } from './fullText'
import { startNavigation, where } from './navigation'
import { rowsPerPage } from './preferences'
import { client, listQuery, showCve, summaryQuery } from './queries'
import { keepTogether } from './sync'
import { askedByAddress } from './tour/start'
import { startAddress } from './views'

// The first answers are asked for side by side, before the first component runs. A failed one is asked for again, and
// shown, by the page that needs it.
const noop = () => undefined
client.query(summaryQuery).catch(noop)
if (location.pathname === '/' && !location.search) {
  const start = await startAddress()
  if (start) history.replaceState(null, '', start)
}
// Before the start page of the person replaces the address.
askedByAddress()
keepTogether()
showFullTexts()
startNavigation((cve) => void showCve(cve))
const { page, params, number } = where.get()
const kind = listKinds[page]
if (kind) client.query(listQuery(kind, { params, number, rows: rowsPerPage.get() })).catch(noop)

const root = document.getElementById('root')
if (root)
  createRoot(root).render(
    <StrictMode>
      <App />
    </StrictMode>,
  )

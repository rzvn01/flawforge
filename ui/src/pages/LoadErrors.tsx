import { tr } from '@/lang'
import { useQueryErrorResetBoundary } from '@tanstack/react-query'
import { RefreshCw } from 'lucide-react'
import { Component, startTransition, useEffect, type ReactNode } from 'react'
import { StartingError } from '@/api'
import { PageHeader } from '@/parts/PageHeader'
import { Button } from '@/parts/ui/button'
import { ErrorText } from '@/parts/ui/form'
import { messageOf } from '@/words'

interface Props {
  children: ReactNode
  /** When this changes, for example with the address, the page is tried again. */
  again?: unknown
  /** The name of one part of a page: only this part is replaced by the message. */
  part?: string
  /** Stands beside "Try again". */
  way?: ReactNode
}
/** One broken part does not take the app with it: it says what failed and offers to try again. */
export function LoadErrors(props: Props) {
  const { reset } = useQueryErrorResetBoundary()
  return <Boundary {...props} onReset={reset} />
}

class Boundary extends Component<Props & { onReset: () => void }, { error: unknown; seen: unknown }> {
  override state = { error: null as unknown, seen: this.props.again }
  static getDerivedStateFromError(error: unknown) {
    return { error }
  }
  static getDerivedStateFromProps({ again }: Props, state: { error: unknown; seen: unknown }) {
    return again === state.seen ? null : { error: null, seen: again }
  }
  tryAgain = () => {
    this.props.onReset()
    startTransition(() => this.setState({ error: null }))
  }
  /** The button goes away with the message, so the keyboard goes on to the page. */
  press = () => {
    document.querySelector('main')?.focus({ preventScroll: true })
    this.tryAgain()
  }
  override render() {
    const { error } = this.state
    if (!error) return this.props.children
    const { part, way } = this.props
    if (part)
      return (
        <section className="flex flex-wrap items-center gap-3 border-t px-(--edge) py-3">
          <h2 className="text-base font-semibold">{part}</h2>
          <ErrorText>{messageOf(error)}</ErrorText>
          <Button onClick={this.press}>
            <RefreshCw />
            {tr('Try again')}
          </Button>
          {way}
        </section>
      )
    if (error instanceof StartingError) return <Starting onReady={this.tryAgain} />
    return (
      <div>
        <PageHeader title={tr('This page could not be loaded')} about={messageOf(error)}>
          <Button variant="primary" data-action="retry" onClick={this.press}>
            <RefreshCw />
            {tr('Try again')}
          </Button>
        </PageHeader>
        <LoadingPageGoes />
      </div>
    )
  }
}

/** The loading page in index.html lies over everything until the first page is complete. */
export function LoadingPageGoes() {
  useEffect(() => {
    document.documentElement.dataset.started = '1'
    document.getElementById('boot')?.remove()
  }, [])
  return null
}

/** After a restart the server reads the inventory first; the page asks again by itself. */
function Starting({ onReady }: { onReady: () => void }) {
  useEffect(() => {
    const timer = setInterval(onReady, 8000)
    return () => clearInterval(timer)
  }, [onReady])
  return (
    <div className="boot" role="status">
      <LoadingPageGoes />
      <div className="sky" aria-hidden="true">
        <i className="orb o1" />
        <i className="orb o2" />
        <i className="orb o3" />
        <div className="mesh" />
      </div>
      <div className="boot-card">
        <span className="mark">
          <i />
          <i />
          <i />
        </span>
        <p className="boot-name">FlawForge</p>
        <div className="boot-bar">
          <i />
        </div>
        <p className="boot-title">{tr('Loading the vulnerability inventory')}</p>
        <p className="boot-line">{tr('After a restart this takes a few minutes. This page continues on its own.')}</p>
      </div>
    </div>
  )
}

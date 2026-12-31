import '@testing-library/jest-dom/vitest'
import { cleanup, configure } from '@testing-library/react'
import { afterEach } from 'vitest'

afterEach(cleanup)

// A computer that does other work too needs longer than the usual second until something is on the page.
configure({ asyncUtilTimeout: 10_000 })

// public/theme.js puts these on the page; jsdom lacks the rest.
Object.assign(globalThis, { applyLook: () => undefined, contrast: () => 21 })

// jsdom has no layout, so nothing in it ever changes its size.
globalThis.ResizeObserver = class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

// jsdom has no fonts to wait for.
Object.defineProperty(document, 'fonts', { value: { ready: Promise.resolve() } })

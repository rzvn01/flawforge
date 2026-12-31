import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { pageFile } from './newVersion'

const own = '<script type="module" src="/assets/index-AAAAAAAA.js"></script>'
const other = '<script type="module" src="/assets/index-BBBBBBBB.js"></script>'
const reload = vi.fn()
const now = () => Promise.resolve()
/** These versions answer, one after the other; the last one goes on. */
const answering = (...pages: string[]) => vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(pages.length > 1 ? pages.shift() : pages[0]))))
const missing = (times: number) => {
  let left = times
  return vi.fn(() => (left-- > 0 ? Promise.reject(Error('404')) : Promise.resolve('page')))
}

beforeEach(() => {
  document.head.innerHTML = own
  sessionStorage.clear()
  reload.mockReset()
  vi.stubGlobal('location', { reload })
})
afterEach(() => {
  document.head.innerHTML = ''
  vi.unstubAllGlobals()
})

it('asks for a file again while its version still answers', async () => {
  answering(other, other, own, other, other, own, other, other, own, other)
  expect(await pageFile(missing(9), now)).toBe('page')
  expect(reload).not.toHaveBeenCalled()
})
it('loads everything again once when only another version answers', async () => {
  answering(other)
  const load = missing(99)
  await expect(pageFile(load, now)).rejects.toThrow('Save what you typed')
  expect(load).toHaveBeenCalledTimes(5)
  await expect(pageFile(load, now)).rejects.toThrow('is missing on the server')
  expect(load).toHaveBeenCalledTimes(25)
  expect(reload).toHaveBeenCalledTimes(1)
})
it('finds the file after it was loaded again a moment ago', async () => {
  sessionStorage.setItem('reloaded', String(Date.now()))
  answering(other)
  expect(await pageFile(missing(12), now)).toBe('page')
  expect(reload).not.toHaveBeenCalled()
})
it('stays without a server', async () => {
  vi.stubGlobal('fetch', vi.fn(() => Promise.reject(Error('offline'))))
  await expect(pageFile(missing(9), now)).rejects.toThrow('cannot be reached')
  expect(reload).not.toHaveBeenCalled()
})

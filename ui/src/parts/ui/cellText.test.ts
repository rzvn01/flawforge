import { expect, it } from 'vitest'
import { textOf } from './cellText'

function text(html: string, row = '') {
  const table = document.createElement('table')
  table.innerHTML = `<tbody><tr ${row}><td>${html}</td></tr></tbody>`
  document.body.replaceChildren(table)
  const cell = table.querySelector('td')
  return cell && textOf(cell)
}

it('leaves out every second line, what is not shown, and the titles of pictures', () => {
  const name = '<a>Windows 10</a><span data-second>Pro 22H2</span><span data-second>No fix</span><small style="display: none">hidden</small><svg><title>Star</title></svg>'
  expect(text(name)).toBe('Windows 10')
  expect(text(name, 'style="display: none"')).toBe('Windows 10')
})
it('counts a list to choose from as what is chosen', () => {
  expect(text('<select><option>Reader</option><option selected>Analyst</option></select>')).toBe('Analyst')
})
it('keeps a number apart from the small text beside it, and a cut name in one piece', () => {
  expect(text('40<small>3 to update</small>')).toBe('40 3 to update')
  expect(text('CVE-2027-1<span style="margin-left: 8px">KEV</span>')).toBe('CVE-2027-1 KEV')
  expect(text('Upload<div>Web team</div>')).toBe('Upload Web team')
  expect(text('<span><span style="display: inline-block">web</span>-10.0.0.1</span>')).toBe('web-10.0.0.1')
  expect(text('<span style="display: inline-flex"><span style="display: block">registry</span><span style="display: block">/web:1</span></span>')).toBe('registry/web:1')
})

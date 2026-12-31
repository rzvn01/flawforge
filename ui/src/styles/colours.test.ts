import { expect, test } from 'vitest'

// The design has its own names for colours and none of those that Tailwind brings. A class with one of them does nothing, and
// what is on top of everything then gets the background of the browser: the page is gone.
test('no class names a colour that the design does not have', () => {
  const files = import.meta.glob<string>('../**/*.tsx', { eager: true, query: '?raw', import: 'default' })
  const wrong = Object.entries(files).flatMap(([file, text]) => [...text.matchAll(/(?<=[\s'"`:])(?:bg|text|border|shadow|outline|fill|stroke|ring)-(?:black|white|(?:gray|slate|zinc|neutral|red|green|blue|yellow|orange|teal)-\d+)\b[^\s'"`]*/g)].map(([name]) => file + ': ' + name))
  expect(Object.keys(files).length).toBeGreaterThan(100)
  expect(wrong).toEqual([])
})

import { afterAll, describe, expect, it } from 'vitest'
import { languages, speak } from './lang'
import { readDay, readNumber } from './reading'
import { dayAndMonth, num, shortDate } from './words'

describe.each(Object.keys(languages))('what is written in %s', (code) => {
  it('is read back', () => {
    speak(code, {})
    for (let m = 1; m <= 12; m++)
      for (const d of ['01', '09', '28']) {
        const day = `2026-${String(m).padStart(2, '0')}-${d}`
        expect([day, readDay(shortDate(day) + ' x')]).toEqual([day, Date.parse(day)])
      }
    for (const n of [0, 7, 999, 1203, 12345, 1234567]) expect([num(n), readNumber(num(n)), readNumber(num(n) + ' x')]).toEqual([num(n), n, n])
    expect(readNumber('55%')).toBe(55)
    expect([readNumber('8.0.4'), readNumber('2.17'), readDay('openssl 3'), readDay(dayAndMonth('2026-03-04'))]).toEqual([null, null, null, null])
  })
  afterAll(() => speak('en', {}))
})

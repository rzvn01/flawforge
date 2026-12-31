// public/theme.js as the page has it: a plain script whose functions the app uses.
import file from '../../public/theme.js?raw'

interface Theme {
  contrast: (a: string, b: string) => number
  mix: (a: string, b: string, share: number) => string
  accentOf: (accent: string) => { light: string; dark: string }
}
const text = file.slice(0, file.indexOf('// The page'))
// eslint-disable-next-line @typescript-eslint/no-implied-eval, @typescript-eslint/no-unsafe-call
export const { contrast, mix, accentOf } = new Function(text + '\nreturn { contrast, mix, accentOf }')() as Theme

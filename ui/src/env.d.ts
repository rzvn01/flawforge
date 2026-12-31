/// <reference types="vite/client" />
// From public/theme.js, which runs before anything is drawn. The sign-in page loads the same file.
declare function applyLook(): void
declare function contrast(a: string, b: string): number

declare namespace React {
  /** Styles may set variables of the stylesheet. */
  interface CSSProperties {
    [variable: `--${string}`]: string | number | undefined
  }
}

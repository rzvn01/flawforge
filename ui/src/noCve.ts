import { tr } from '@/lang'
/** A flaw that has no CVE number yet goes by the name that its scanner gives it, such as GHSA-xxxx-xxxx-xxxx. */
export const hasNumber = (id: string) => /^CVE-/i.test(id)
export const noNumber = tr('No CVE number yet. This is the name that the scanner uses. Exploit data (KEV, EPSS) is only known for CVE numbers.')

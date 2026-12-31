/** What to install for a build of Windows. The number comes from the list of Windows updates and is only digits; without one, the update is not known. */
export const windowsUpdateText = (kb: string) => (/^\d+$/.test(kb) ? `KB${kb} or a later cumulative update` : 'the update is not known')

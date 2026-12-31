/** How a setting should be. Most checklists begin each rule with "Ensure", which says nothing here. */
export function shouldBe(title: string) {
  const text = title.replace(/^ensure (that )?/i, '').replace(/\.$/, '')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

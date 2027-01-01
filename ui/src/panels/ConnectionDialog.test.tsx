import { QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client } from '@/queries'
import { ConnectionDialog } from './ConnectionDialog'

vi.mock('@/api')

const kind = {
  id: 'greenbone', title: 'Greenbone', about: 'Reads reports.',
  fields: [
    { id: 'name', label: 'Name', type: 'text', needed: true },
    { id: 'address', label: 'Address', type: 'text', needed: true, target: true },
    { id: 'password', label: 'Password', type: 'secret', needed: true },
    { id: 'fingerprint', label: 'Fingerprint of the certificate', type: 'text', target: true },
  ],
}
beforeEach(() => {
  client.clear()
  vi.clearAllMocks()
})
async function open(id?: string, may = true) {
  vi.mocked(api.connections).mockResolvedValue({ items: [], kinds: [kind], editing: { on: true, may, key: true, ignored: 0 } } as never)
  vi.mocked(api.connectionDetail).mockResolvedValue({ connection: { id: '1', name: 'Office', kind: 'greenbone', state: 'ok' }, mark: 'm', values: { name: 'Office', address: 'x', fingerprint: 'a' }, set: {}, history: [], password: { set: true, here: true, configured: false } } as never)
  await act(async () => {
    render(<QueryClientProvider client={client}><ConnectionDialog id={id} /></QueryClientProvider>)
    await Promise.resolve()
  })
  return userEvent.setup()
}

it('says in its own words that the password is needed again', async () => {
  const user = await open('1')
  const password = await screen.findByLabelText('Password')
  expect(password).toHaveAttribute('placeholder', 'Leave empty to keep it')
  await user.type(screen.getByLabelText(/Fingerprint/), 'b')
  expect(password).toHaveAttribute('placeholder', 'Type it again')
  await user.click(screen.getByRole('button', { name: 'Save' }))
  expect(screen.getByText('Type the password again: you changed where it goes.')).toBeVisible()
  expect(password).toHaveFocus()
  expect(api.changeConnection).not.toHaveBeenCalled()
})
it('keeps the buttons in sight when the server allows no changes', async () => {
  await open('1', false)
  await screen.findByLabelText('Password')
  for (const name of ['Pause', 'Remove', 'Save']) {
    expect(screen.getByRole('button', { name })).toBeDisabled()
    expect(screen.getByRole('button', { name }).title).toMatch(/switched off by the configuration/)
  }
})
it('names a field that is empty', async () => {
  const user = await open()
  await user.type(await screen.findByLabelText('Name'), 'Office')
  await user.click(screen.getByRole('button', { name: 'Add' }))
  expect(screen.getByText('Address is needed.')).toBeVisible()
  expect(api.addConnection).not.toHaveBeenCalled()
})

const wazuh = {
  ...kind, id: 'wazuh', title: 'Wazuh',
  fields: [...kind.fields.map((f) => (['address', 'fingerprint'].includes(f.id) ? { ...f, for: 'password' } : f)),
    { id: 'apiAddress', label: 'Address of the Wazuh API', type: 'text', target: true, for: 'apiPassword' },
    { id: 'apiPassword', label: 'Password of the Wazuh API', type: 'secret' },
  ],
}
async function openWazuh(values: object) {
  const user = await open()
  vi.mocked(api.connections).mockResolvedValue({ items: [], kinds: [wazuh], editing: { on: true, may: true, key: true, ignored: 0 } } as never)
  vi.mocked(api.connectionDetail).mockResolvedValue({ connection: { id: '2', name: 'Wazuh', kind: 'wazuh', state: 'ok' }, mark: 'm', values: { name: 'Wazuh', address: 'x', ...values }, set: {}, history: [], password: { set: true, here: true }, secondPassword: { set: 'apiAddress' in values } } as never)
  vi.mocked(api.changeConnection).mockResolvedValue({} as never)
  client.clear()
  document.body.innerHTML = ''
  await act(async () => {
    render(<QueryClientProvider client={client}><ConnectionDialog id="2" /></QueryClientProvider>)
    await Promise.resolve()
  })
  return user
}
it('asks for the second password alone when its address is new', async () => {
  const user = await openWazuh({})
  await user.type(await screen.findByLabelText(/Address of the Wazuh API/), 'https://manager:55000')
  await user.click(screen.getByRole('button', { name: 'Save' }))
  expect(screen.getByText('Password of the Wazuh API is needed.')).toBeVisible()
  expect(screen.getByLabelText('Password')).toHaveAttribute('placeholder', 'Leave empty to keep it')
  await user.type(screen.getByLabelText('Password of the Wazuh API'), 'two')
  await user.click(screen.getByRole('button', { name: 'Save' }))
  expect(api.changeConnection).toHaveBeenCalledWith('2', { mark: 'm', values: { apiAddress: 'https://manager:55000' }, secondPassword: 'two' }, 'connections')
})
it('asks for neither password when the second part goes away', async () => {
  const user = await openWazuh({ apiAddress: 'https://manager:55000' })
  await user.clear(await screen.findByLabelText(/Address of the Wazuh API/))
  await user.click(screen.getByRole('button', { name: 'Save' }))
  expect(api.changeConnection).toHaveBeenCalledWith('2', expect.objectContaining({ mark: 'm' }), 'connections')
})

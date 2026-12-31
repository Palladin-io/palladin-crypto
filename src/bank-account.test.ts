import { describe, expect, it } from 'vitest'
import type { BankAccountContentV1, MemberSecretV1 } from './index'
import { createEntryShareSnapshot, encodeMemberSecret, listGrantableFieldIds, parseMemberSecret, projectAgentDiscovery, projectGrantPayloadV5, projectMemberIndex } from './index'

const content: BankAccountContentV1 = {
  iban: 'PL61109010140000071219812874', accountHolder: 'Jan Kowalski', bankName: null, bic: null, notes: null, customFields: [],
}
const account: MemberSecretV1 = {
  schema: 'palladin.member-secret.v1', entryType: 'bankAccount', memberLabel: 'Konto', agentLabel: null, discoverable: false,
  description: null, icon: null, color: null, content,
  agentFieldAccess: Object.fromEntries(['memberLabel', 'agentLabel', 'description', 'icon', 'color', 'entryType', 'notes',
    'bankAccount.iban', 'bankAccount.accountHolder', 'bankAccount.bankName', 'bankAccount.bic'].map((id) => [id, 'never'])),
}

describe('bank account Entry', () => {
  it('round-trips, lists a masked IBAN and shares the account', () => {
    expect(parseMemberSecret(encodeMemberSecret(account))).toEqual(account)
    expect(projectMemberIndex(account)).toMatchObject({ entryType: 'bankAccount', username: 'PL61 •••• 2874', urlDomain: null })
    expect(createEntryShareSnapshot(account).fields.map((field) => field.id)).toEqual(['bankAccount.iban', 'bankAccount.accountHolder'])
  })

  it('refuses a wrong checksum and every path to an Agent', async () => {
    expect(() => encodeMemberSecret({ ...account, content: { ...content, iban: 'PL61109010140000071219812875' } })).toThrow()
    expect(() => encodeMemberSecret({ ...account, agentFieldAccess: { ...account.agentFieldAccess, 'bankAccount.iban': 'onGrantRuntime' } })).toThrow()
    expect(projectAgentDiscovery(account)).toBeNull()
    expect(listGrantableFieldIds(account)).toEqual([])
    await expect(projectGrantPayloadV5(account, ['bankAccount.iban'])).rejects.toThrow()
  })
})

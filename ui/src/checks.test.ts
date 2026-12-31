import { expect, it } from 'vitest'
import { shouldBe } from './checks'

it('says how a setting should be', () =>
  expect(['Ensure SMBv1 is disabled.', 'Ensure that a firewall is enabled', "Ensure 'Enforce password history' is set to '24 or more password(s)'.", 'ensure permissions on /etc/passwd are configured', 'Disable USB storage', 'Ensured'].map(shouldBe)).toEqual(['SMBv1 is disabled', 'A firewall is enabled', "'Enforce password history' is set to '24 or more password(s)'", 'Permissions on /etc/passwd are configured', 'Disable USB storage', 'Ensured']))

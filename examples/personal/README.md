# Personal assistant on one computer

**Goal.** Let a scheduling assistant find free time without revealing meeting titles or sending invitations silently. This is a proposed adapter example.

1. Select one calendar in the operator app. Give the enrolled assistant `calendar.free_busy` until revoked. Limit requests to seven days and return time ranges only.
2. To let the agent request an invitation, grant separate `invitation.send` eligibility with approval every time. Review the calendar, recipients, time zone, start, end and text in the private app. A changed recipient invalidates approval.
3. Deny access to the rest of the account. Disable the adapter if the provider or client cannot meet the required identity and data controls.
4. Investigate an unexpected invitation by joining its provider reference to the broker's operation, decision, approval and credential reference. Record counts and opaque references. Keep event text and attendee addresses out of logs.

A proposed personal installation uses a local dashboard, SQLite and a credential store isolated from the agent. A separate service identity is important when the agent can run commands. A same-user demonstration cannot claim isolation from the user's other applications. Without an independent audit witness, show the reduced assurance and keep real writes disabled. See [deployment profiles](../../docs/design.md#deployment-profiles).

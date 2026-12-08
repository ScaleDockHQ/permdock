# Presets and recipes

## Presets

A preset is an archetype plus the features, auth, backend, framework, integrations and Cloud services an app needs, encoded as a code that starts with `p1` ([presets](https://permdock.com/docs/concepts/presets)). The user builds one at [permdock.com/create](https://permdock.com/create), or you pass flags.

```bash
npx permdock init --preset <code> --dry-run
npx permdock init --archetype b2b --framework hono --auth clerk --backend drizzle --feature approvals --dry-run
npx permdock preset decode <code>
```

| Flag            | Values                                                                                                                                 |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `--archetype`   | `b2b`, `agent`, `marketplace`, `api`, `internal`, `consumer`                                                                           |
| `--framework`   | `next`, `hono`, `express`, `none`                                                                                                      |
| `--auth`        | `custom`, `supabase`, `better-auth`, `clerk`, `jwt`                                                                                    |
| `--backend`     | `memory`, `supabase`, `drizzle`, `prisma`                                                                                              |
| `--feature`     | `tenancy`, `custom-roles`, `approvals`, `operations`, `decision-log`, `limits`, `plans`, `ownership`, `api-keys`, `rls`, `invitations` |
| `--integration` | `ai-sdk`, `mcp`, `shadcn`, `react-native`                                                                                              |
| `--service`     | `cloud-decision-log`, `cloud-approvals`, `cloud-snapshots`, `cloud-hosted-grants`                                                      |

`permdock preset decode <code>` ends with the `init` flags that select the same preset.

`init` keeps every file that exists unless `--force` is passed, installs nothing and calls no network. It prints the `npm install` line, the `npx shadcn add` line for the recipes and the docs pages to read. Run what it prints, then `permdock doctor`.

What `init` writes is the app's own code: `src/permissions.ts`, `src/policy.ts`, `src/permdock.ts` (`definePermDock` with a `profile` from `NODE_ENV`), `src/session.ts`, `src/data.ts`, the framework file and `permdock.config.ts` ([what each choice writes](https://permdock.com/docs/cli/init#generated-files)). With `--auth custom` the session returns `null` until it is wired, so every check denies; a provider's session calls its `subjectFrom*`. With `--backend memory` the loaders return demo rows: replace them, and do not add rules to them.

### Who owns what

- The `permdock` package owns every rule: evaluation, role ceilings, approval binding, limits, token checks. `npm update` reaches it.
- The app owns declarations (`definePermissions`, `definePolicy` data, `definePermDock` options) and presentation (recipes).
- Never copy evaluation logic out of the package into the app, and never change a recipe so it decides on its own; it renders what `useGate` returns.

`profile: "prod"` throws at startup when a store or limits a feature needs are missing ([apps and profiles](https://permdock.com/docs/concepts/apps)). Do not switch the profile to silence it; pass the store.

## Recipes

The `@permdock` shadcn registry holds UI built from the app's own components on `useGate` ([recipes](https://permdock.com/docs/concepts/recipes)). PermDock ships no visible component besides `<Protected>`.

```bash
npx shadcn@latest add https://permdock.com/r/gated-button.json
npx shadcn@latest add https://permdock.com/r/preset-<code>.json
```

| Recipe                                         | Use                                                                                        |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `gated-button`                                 | A button that is hidden, disabled with the reason, or asks for approval                    |
| `approval-request-dialog`                      | A note and a request for an `approval-required` action                                     |
| `tenant-switcher`                              | The tenants the user is a member of                                                        |
| `role-picker`                                  | Only the roles the user may hand out                                                       |
| `custom-role-editor`                           | Only the permissions the editor holds                                                      |
| `upgrade-prompt`                               | The plans that would grant the action                                                      |
| `redacted-field`                               | One field, or a blurred placeholder where `useRedaction` hides it                          |
| `redacted-block`                               | Content when granted, else a blurred stand-in with the reason                              |
| `invite-member-form`                           | An address and a role the user may hand out, for `decideInvitation`                        |
| `access-summary`                               | What `accessSummary` answered for one member                                               |
| `api-key-form`                                 | A name and an access level for a key, from `credentialPermissions`, for `decideCredential` |
| `consent-screen`                               | What `describeConsent` answered for a client's request, with Allow and Deny                |
| `connected-apps`                               | The clients of `ConnectedClientSource.clientsFor`, each with a `revoke` button             |
| `plan-preview`                                 | The steps `decidePlan` answered, each with its outcome and reason                          |
| `gated-button-native`, `upgrade-prompt-native` | The same on React Native Reusables                                                         |

Each recipe that calls a hook needs `PermDockProvider` from `permdock/react` or `permdock/react-native`; `access-summary`, `consent-screen`, `connected-apps` and `plan-preview` render what the server answered and need none. A recipe hides or disables a control; the server checks the action again, so the guard from the Guard step stays.

✓ The recipe renders `useGate`'s `hidden`, `disabled`, `needsApproval` and `reason`, and the server action it calls asserts the same permission.

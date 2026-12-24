# Mascot-Guided Identity Experience — v1 Implementation Baseline

This document records the implementation decisions locked for the first production-capable Kubidm Guide System. It
supplements the architecture, mascot, guided-journey and authentication UI documents. Where an earlier document
describes one of these items as provisional or future work, this baseline is the newer decision.

The crab that moves about on the page came later, see [Mascot animation](mascot_animation.md). An animation made with
Rive was planned here, and was removed without having been finished.

## Status

The guidance is in the product, behind deployment controls. The existing authentication, credential-policy, session,
OAuth/OIDC, and protocol behavior remains authoritative.

Animation never decides policy, authentication success, credential validity, or navigation.

## Canonical identity badge

The badge is no longer provisional for v1.

`server/core/static/img/guide/kubidm-identity-glyph.svg` is the compact vector representation of the dark badge worn on
the Kubidm Identity Band. Its geometry follows the approved mascot artwork rather than introducing a generic lock or
unrelated identity icon.

## Canonical mascot assets

The still pictures are:

```text
server/core/static/img/guide/
├── kubidm-identity-glyph.svg
├── crab-idle.webp
├── crab-welcome.webp
├── crab-guide.webp
├── crab-protect.webp
├── crab-working.webp
├── crab-success.webp
├── crab-warning.webp
└── crab-goodbye.webp
```

The character remains the locked shell-less B1-derived model:

- broad coral/orange body;
- no secondary, back, mint, decorative, or implied shell;
- six compact visible walking legs;
- asymmetric Guide and Guardian claws;
- short eye stalks and restrained expression vocabulary;
- permanent dark-teal Kubidm Identity Band with pale stripe and side knot/tail; and
- dark identity badge centered on the band.

All pose artwork comes from the same approved canonical pose sheet. There are intentionally no `crab-*.svg` pose files
and no separate `crab-travel` asset. Travel uses the idle pose.

## Presentation rollout

`KUBIDM_GUIDED_UI` selects guidance amount:

```text
off      no guide integration, for anybody
subtle   compact messages, only for what is missing and for the steps
full     a message on every page and step of the guide (the default when unset)
```

Backward-compatible truthy values map to `full`; false-like values map to `off`; unknown values fail closed to `off`.

The switch affects presentation only. It does not alter server policy, allowed mechanisms, credential validation,
session issuance, or endpoint behavior.

## Motion rollout

`KUBIDM_GUIDED_MOTION` selects the deployment motion ceiling:

```text
auto      the crab made of parts, see mascot_animation.md
full      the same as auto
reduced   still pictures
static    still pictures
```

With `prefers-reduced-motion: reduce` the crab only fades in and out, whatever the deployment configuration says. Motion
is never required to understand or complete a workflow.

## Teaching familiarity and decay

Teaching familiarity is local presentation state, not account/security state. The browser may remember only story
identifiers seen, optional-suggestion dismissal counts/timestamps, and whether onboarding teaching has completed.

It stores no usernames, account identifiers, credentials, tokens, policy decisions, or authentication results. This
state may make Kubidm quieter; it can never satisfy security policy or change an authentication decision.

## Production journey coverage

The v1 product integration covers the primary experience surfaces.

### Authentication

- first encounter and remembered-user variants;
- server-ranked method choice;
- passkey and hardware-security-key teaching;
- password, TOTP, and backup-code states;
- native WebAuthn pending/cancellation/error lifecycle;
- authentication denial and login/session errors;
- OAuth destination context; and
- reauthentication context.

### Confirmed authentication -> Applications

Normal login records only a short-lived pending-attempt timestamp in `sessionStorage`; OAuth and reauthentication are
excluded. Only an authenticated Applications render may consume it and emit:

```text
success -> travel -> idle
```

Client-side WebAuthn assertion is never treated as successful authentication.

### Applications

- confirmed arrival and signature travel state;
- quiet settled state;
- non-overlapping mascot safe zone; and
- explicit empty-applications explanation.

### Profile

- read-only/protected posture;
- edit-unlock/reauth explanation;
- edit state; and
- authoritative change-review guidance.

### Credentials

- authoritative policy warning/protection states;
- non-scoring factual setup progress;
- pending-change review;
- passkey/TOTP/password enrollment guidance; and
- optional passkey recommendation with reminder decay.

### Logout

- goodbye state when confirmation opens;
- restored state when logout is cancelled; and
- no delay before navigation when logout is confirmed.

## UI Lab and tests

The debug-only `/ui/_lab` is the deterministic review harness, see `server/core/UI_LAB.md`. The tests are described in
`server/core/tests/guide/README.md`.

## Security invariants

The v1 implementation preserves these non-negotiable rules:

1. Normal UI and server state remain authoritative.
2. A recommendation never changes what policy allows.
3. Valid alternatives are not rendered as warnings or failures.
4. Critical security states use less motion and personality, not more.
5. Native browser/WebAuthn UI takes visual priority while active.
6. Authentication, form submission, and navigation never wait for mascot animation.
7. Success is shown only after a confirmed product/server outcome.
8. Mascot placement reserves space and does not cover actionable controls.
9. Reduced and static behavior remains fully usable.
10. Renderer failures degrade to normal Kubidm UI rather than blocking identity workflows.
11. The guide makes no request to another host.
